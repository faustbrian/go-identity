//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// Reuse the populated native password-reader fixture. This tests the real
// reader and schema, not issuance or proof consumption; the native transfer
// command must separately prove that it creates this link atomically.
func testNativeTransferredSessionRead(t *testing.T, ctx context.Context, pool *database.Pool, config SessionServiceConfig, source session.Session, now time.Time) {
	t.Helper()
	steps, err := (TransferMigrationSource{Schema: config.Repository.Schema, Version: 90001}).Load(ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("selected transfer history missing", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("transfer migration failed over populated history", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	parent, err := source.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://transfer.example"
	target, err := session.NewSessionTransferTarget(origin, config.Validation.Audience, session.TransferResponseOnly)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := secret.DigestForTransfer(config.Validation.LookupKeys[0], string(parent.TenantID), target)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := SessionAuthorityKeys(parent.TenantID, parent.UserID, parent.FamilyID, "transfer-read-child")
	if err != nil {
		t.Fatal(err)
	}
	child, err := session.PlanTransferredSession(source, session.TransferredSessionPlan{Target: target, SessionID: "transfer-read-child", AuthorityScopeKey: keys.Session, Lookup: digest}, now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := child.Bindings()
	payload, expiry, err := encodeRecord(child)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8)`, string(b.TenantID), b.SessionID, string(b.UserID), b.FamilyID, int64(digest.KeyVersion), digest.Sum[:], expiry, string(payload)); err != nil {
		t.Fatal("cannot seed exact durable child fixture", err)
	}
	t.Cleanup(func() {
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, string(b.TenantID), b.SessionID); err != nil {
			t.Error("cannot remove owned transfer fixture", err)
		}
	})
	credential, err := session.NewCredential(session.CredentialBearer, secret)
	if err != nil {
		t.Fatal(err)
	}
	request := session.GetRequest{TenantID: b.TenantID, Credential: credential}
	service, err := NewTransferredSessionService(pool, config, target)
	if err != nil {
		t.Fatal(err)
	}
	denied := func(origin string) {
		t.Helper()
		if result, err := service.Get(ctx, request, origin); err != nil || result.Authenticated() {
			t.Fatal("native transfer reader accepted an absent or revoked link", err)
		}
	}
	denied(origin) // The child row alone does not establish a transfer.
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO session_store.session_transfer_links(tenant_id,child_session_id,source_session_id,source_version,source_family_version,target_origin,target_audience,delivery) VALUES($1,$2,$3,1,1,$4,$5,'response')`, string(b.TenantID), b.SessionID, parent.SessionID, origin, target.Audience()); err != nil {
		t.Fatal("cannot seed the original exact link", err)
	}
	denied("https://other.example")
	result, err := service.Get(ctx, request, origin)
	if err != nil || !result.Authenticated() || result.ValidateAt(origin, now) != nil || !result.ValidUntil().Equal(now.Add(20*time.Second-config.Validation.ClockUncertainty)) {
		t.Fatal("exact native transfer was not admitted with original validity", err)
	}
	observed, err := result.Record().Bindings()
	if err != nil || observed.SessionID != b.SessionID || observed.FamilyID != parent.FamilyID || observed.UserID != parent.UserID {
		t.Fatal("target read returned a different session or identity", err)
	}
	if _, err = pool.Raw().Exec(ctx, `UPDATE session_store.session_transfer_links SET target_origin=$1 WHERE tenant_id=$2 AND child_session_id=$3`, "https://different.example", string(b.TenantID), b.SessionID); err != nil {
		t.Fatal("cannot change test-owned link scope", err)
	}
	denied(origin) // Matching wire lookup is not enough if the stored binding differs.
	if _, err = pool.Raw().Exec(ctx, `UPDATE session_store.session_transfer_links SET target_origin=$1 WHERE tenant_id=$2 AND child_session_id=$3`, origin, string(b.TenantID), b.SessionID); err != nil {
		t.Fatal("cannot restore test-owned link scope", err)
	}
	if _, err = pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(b.TenantID), b.SessionID); err != nil {
		t.Fatal("cannot revoke the test-owned child", err)
	}
	denied(origin)
	if _, err = pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='active' WHERE tenant_id=$1 AND session_id=$2`, string(b.TenantID), b.SessionID); err != nil {
		t.Fatal("cannot restore the test-owned child for the separate source case", err)
	}
	if _, err = pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(b.TenantID), parent.SessionID); err != nil {
		t.Fatal("cannot simulate primary state transition in owned fixture", err)
	}
	t.Cleanup(func() {
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='active' WHERE tenant_id=$1 AND session_id=$2`, string(b.TenantID), parent.SessionID); err != nil {
			t.Error("cannot restore test-owned parent fixture", err)
		}
	})
	denied(origin)
}
