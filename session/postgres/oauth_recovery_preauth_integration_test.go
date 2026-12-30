//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// The OAuth recovery-attempt fence's database boundary: a browser carrying an
// OAuth signin intent passes only when the signin's committed MFA challenge
// consumed it at that challenge's fingerprint and generation. A primary or
// passkey continuation, another consumer, or a moved fingerprint or
// generation is refused. RequireMFAOAuthConsumedPreAuthRecoveryAttempt checks
// its attempt Work's binding, command and descriptor before reaching exactly
// this read with the OAuth origin.
func TestOAuthRecoveryConsumedBrowserFencePostgres(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	history, err := (PreAuthMigrationSource{Schema: "session_store", Version: 30}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install native pre-auth history", err)
		}
	}
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	now := time.Now().UTC().Truncate(time.Second)
	command := func(id identity.CommandID, purpose string, committed bool) []byte {
		t.Helper()
		raw, err := base64.RawURLEncoding.DecodeString(string(id))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,decode(repeat('07',32),'hex'),1,decode('01','hex'))`, raw, purpose); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, raw, purpose); err != nil {
			t.Fatal(err)
		}
		if !committed {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET state='pending',generation=1,attempt=1,lease_owner=$2,lease_until=now()+interval '1 minute',heartbeat_at=now(),created_at=now(),updated_at=now() WHERE tenant_id='tenant-a' AND purpose=$1 AND command_id=$2`, purpose, raw); err != nil {
				t.Fatal(err)
			}
		}
		if committed {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET state='committed',generation=1,attempt=1,lease_owner=$2,lease_until=now(),heartbeat_at=now(),created_at=now(),updated_at=now(),result_version=1,terminal_class='committed',result=decode('01','hex'),terminal_at=now() WHERE tenant_id='tenant-a' AND purpose=$1 AND command_id=$2`, purpose, raw); err != nil {
				t.Fatal(err)
			}
		}
		return raw
	}
	flowFor := func(t *testing.T, flowID identity.PreAuthTransactionID, action string, consumer []byte) session.PreAuthTransaction {
		t.Helper()
		s, _ := testPreAuth(t, now).Bindings()
		s.Binding.ID, s.Binding.Intent.Action = flowID, action
		// Each browser has its own cookie digest.
		s.Cookie.Sum = sha256.Sum256([]byte(flowID))
		flow, err := session.NewPreAuthTransaction(s)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := encodePreAuth(flow)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.preauth_transactions(tenant_id,flow_id,record,issued_at,expires_at,digest_version,digest,issued_version,version,state,command_id,fingerprint,generation) VALUES($1,$2,$3,$4,$5,$6,$7,$8::numeric,$9::numeric,'consumed',$10,decode(repeat('07',32),'hex'),1)`,
			string(s.Binding.Intent.TenantID), string(flowID), wire, s.Binding.IssuedAt.Format(storedTimeLayout), s.Binding.ExpiresAt.Format(storedTimeLayout), int64(s.Cookie.KeyVersion), s.Cookie.Sum[:], fmt.Sprint(s.Version), fmt.Sprint(s.Version+2), consumer); err != nil {
			t.Fatal("seed consumed browser", err)
		}
		return flow
	}
	fence := func(flowID identity.PreAuthTransactionID, flow session.PreAuthTransaction, primary identity.CommandID, origin consumedPreAuthOrigin) error {
		b := identity.CommandBinding{TenantID: "tenant-a", CommandID: "CQkJCQkJCQkJCQkJCQkJCQ", AnonymousFlowID: string(flowID)}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		return requireMFAConsumedPreAuthOrigin(ctx, tx, func(context.Context) (time.Time, error) { return now, nil }, b, config, flow, primary, origin)
	}
	const challengeID = identity.CommandID("AwMDAwMDAwMDAwMDAwMDAw")
	challenge := command(challengeID, "identity.oauth.mfa-challenge", true)
	oauthFlow := flowFor(t, "AQEBAQEBAQEBAQEBAQEBAQ", "identity.oauth.callback", challenge)
	if err := fence("AQEBAQEBAQEBAQEBAQEBAQ", oauthFlow, challengeID, consumedPreAuthOAuth); err != nil {
		t.Fatal("the OAuth browser consumed by its committed challenge was refused", err)
	}
	refused := func(name string, err error) {
		t.Helper()
		if !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("consumed browser fence admitted", name, err)
		}
	}
	// The primary and passkey origins never accept the OAuth browser.
	refused("primary origin", fence("AQEBAQEBAQEBAQEBAQEBAQ", oauthFlow, challengeID, consumedPreAuthPrimary))
	refused("passkey origin", fence("AQEBAQEBAQEBAQEBAQEBAQ", oauthFlow, challengeID, consumedPreAuthPasskey))
	// A password-primary browser is never an OAuth one.
	const passwordID = identity.CommandID("BAQEBAQEBAQEBAQEBAQEBA")
	password := command(passwordID, "identity.password.signin", true)
	passwordFlow := flowFor(t, "AgICAgICAgICAgICAgICAg", "identity.password.signin", password)
	refused("password browser", fence("AgICAgICAgICAgICAgICAg", passwordFlow, passwordID, consumedPreAuthOAuth))
	// Another command than the signin's committed challenge is refused.
	refused("foreign consumer", fence("AQEBAQEBAQEBAQEBAQEBAQ", oauthFlow, "BQUFBQUFBQUFBQUFBQUFBQ", consumedPreAuthOAuth))
	for name, mutation := range map[string]string{
		"fingerprint": `UPDATE session_store.preauth_transactions SET fingerprint=decode(repeat('02',32),'hex') WHERE flow_id='AQEBAQEBAQEBAQEBAQEBAQ'`,
		"generation":  `UPDATE session_store.preauth_transactions SET generation=generation+1 WHERE flow_id='AQEBAQEBAQEBAQEBAQEBAQ'`,
	} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, mutation); err != nil {
			t.Fatal(err)
		}
		b := identity.CommandBinding{TenantID: "tenant-a", CommandID: "CQkJCQkJCQkJCQkJCQkJCQ", AnonymousFlowID: "AQEBAQEBAQEBAQEBAQEBAQ"}
		err = requireMFAConsumedPreAuthOrigin(ctx, tx, func(context.Context) (time.Time, error) { return now, nil }, b, config, oauthFlow, challengeID, consumedPreAuthOAuth)
		_ = tx.Rollback(ctx)
		refused(name+" mismatch", err)
	}
	// An uncommitted challenge did not consume the browser.
	const pendingID = identity.CommandID("BgYGBgYGBgYGBgYGBgYGBg")
	pending := command(pendingID, "identity.oauth.mfa-challenge", false)
	pendingFlow := flowFor(t, "BwcHBwcHBwcHBwcHBwcHBw", "identity.oauth.callback", pending)
	refused("pending challenge", fence("BwcHBwcHBwcHBwcHBwcHBw", pendingFlow, pendingID, consumedPreAuthOAuth))
}
