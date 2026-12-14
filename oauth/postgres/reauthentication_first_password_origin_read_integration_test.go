//go:build integration

package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestReauthenticationFirstPasswordOriginReadsOnlyCompletedNativeTransaction(t *testing.T) {
	f := firstPasswordOriginFixture(t)
	started, err := f.service.Start(f.ctx, f.startRequest(t, "first-password-origin-read"))
	if err != nil {
		t.Fatal("start original reauthentication", err)
	}
	unusedCallback, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	tx := firstPasswordOriginBegin(t, f)
	got, err := f.service.loadFirstPasswordOrigin(f.ctx, oauthConsumptionSQLWork{tx}, f.source.TenantID, f.source.UserID, started.TransactionID, unusedCallback)
	firstPasswordOriginRefused(t, got, err)
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}

	callback := f.callback(t, started, "fresh")
	defer callback.Input.Destroy()
	result, err := f.service.Callback(f.ctx, callback)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("complete original reauthentication", result.Outcome, err)
	}
	record, err := f.service.Reauthentication(f.ctx, result.Proof.Proof.ID)
	if err != nil {
		t.Fatal(err)
	}
	consumeID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	tx = firstPasswordOriginBegin(t, f)
	work := oauthConsumptionSQLWork{tx}
	origin, _, err := lockOAuthReauthenticationRecord(f.ctx, work, f.config.Schema, identity.CommandBinding{
		CommandID: consumeID, TenantID: f.source.TenantID, UserID: f.source.UserID, OperationID: "identity.password.set",
	}, record, time.Minute)
	if err != nil || origin != started.TransactionID {
		t.Fatal("lock exact proof and its immutable original pointer", err)
	}
	calls := f.provider.calls.Load()
	got, err = f.service.loadFirstPasswordOrigin(f.ctx, work, f.source.TenantID, f.source.UserID, origin, result.CommandID)
	if err != nil {
		t.Fatal("load original completed transaction under caller Work", err)
	}
	binding := got.Input.binding()
	if binding.RecordID != started.TransactionID || binding.CommandID != started.CommandID || binding.TenantID != f.source.TenantID || binding.UserID != f.source.UserID || got.CallbackCommandID != result.CommandID || !got.ExpiresAt.Equal(started.ExpiresAt) {
		t.Fatal("origin read changed native original binding or callback identity")
	}
	original, err := got.Input.original()
	if err != nil || !f.service.possesses(f.source.TenantID, f.bearer, f.csrf, original) {
		t.Fatal("origin did not preserve the authenticating original session", err)
	}
	var untouched bool
	if err := tx.QueryRow(f.ctx, `SELECT consumed_command_id IS NULL AND consumed_purpose IS NULL AND consumed_at IS NULL FROM onetap_oauth.reauthentication_records WHERE proof_id=$1`, string(result.CommandID)).Scan(&untouched); err != nil || !untouched || f.provider.calls.Load() != calls {
		t.Fatal("provenance read consumed proof or contacted provider", err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.assertUnchangedSource(t)
}

func TestReauthenticationFirstPasswordOriginRefusesSubstitutionAndChangedCustody(t *testing.T) {
	f := firstPasswordOriginFixture(t)
	started, err := f.service.Start(f.ctx, f.startRequest(t, "first-password-origin-denials"))
	if err != nil {
		t.Fatal(err)
	}
	callback := f.callback(t, started, "fresh")
	defer callback.Input.Destroy()
	result, err := f.service.Callback(f.ctx, callback)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("complete original reauthentication", err)
	}
	other, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name, mutation string
		tenant         identity.TenantID
		user           identity.UserID
		origin         string
		callback       identity.CommandID
	}{
		{name: "different tenant", tenant: "foreign-tenant"},
		{name: "different user", user: "foreign-user"},
		{name: "different original transaction", origin: string(other)},
		{name: "noncanonical original transaction", origin: "BAQEBAQEBAQEBAQEBAQEBR"},
		{name: "zero original transaction", origin: "AAAAAAAAAAAAAAAAAAAAAA"},
		{name: "different callback", callback: other},
		{name: "noncanonical callback", callback: "BAQEBAQEBAQEBAQEBAQEBR"},
		{name: "zero callback", callback: "AAAAAAAAAAAAAAAAAAAAAA"},
		{name: "active transaction", mutation: `version=1`},
		{name: "different session", mutation: `session_id='foreign-session'`},
		{name: "different session generation", mutation: `session_version=session_version+1`},
		{name: "different origin command", mutation: `origin_command_id=decode(repeat('a3',16),'hex')`},
		{name: "different provider", mutation: `provider_id='foreign-provider'`},
		{name: "different provider configuration", mutation: `configuration_version=configuration_version+1`},
		{name: "different issuer", mutation: `issuer='https://foreign.example'`},
		{name: "different client", mutation: `client_id='foreign-client'`},
		{name: "different redirect", mutation: `redirect_uri='https://foreign.example/callback'`},
		{name: "different state key", mutation: `state_key_version=state_key_version+1`},
		{name: "different state digest", mutation: `state_digest=decode(repeat('a1',32),'hex')`},
		{name: "different PKCE key", mutation: `pkce_key_version=pkce_key_version+1`},
		{name: "different PKCE commitment", mutation: `pkce_commitment=decode(repeat('a2',32),'hex')`},
		{name: "different issue time", mutation: `issued_at=issued_at-interval '1 second'`},
		{name: "different expiry", mutation: `expires_at=expires_at-interval '1 second'`},
		{name: "corrupt authenticated binding", mutation: `binding_ciphertext=decode('01','hex')`},
		{name: "maximum-size malformed binding", mutation: `binding_ciphertext=decode(repeat('01',65536),'hex')`},
		{name: "live secrets on completed version", mutation: `secrets_erased_at=NULL,pkce_ciphertext=decode('01','hex'),state_proof_ciphertext=decode('01','hex')`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			tx := firstPasswordOriginBegin(t, f)
			if scenario.mutation != "" {
				if scenario.name == "different origin command" {
					if _, err := tx.Exec(f.ctx, `WITH claimed AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(repeat('a3',16),'hex'),$1,'identity.oauth.reauthentication-start',decode(repeat('a3',32),'hex'),1,decode('01','hex'))
 RETURNING command_id,tenant_id,purpose)
INSERT INTO identity.commands(tenant_id,purpose,command_id) SELECT tenant_id,purpose,command_id FROM claimed`, string(f.source.TenantID)); err != nil {
						t.Fatal("seed alternate original command", err)
					}
				}
				if _, err := tx.Exec(f.ctx, `UPDATE onetap_oauth.transactions SET `+scenario.mutation+` WHERE tenant_id=$1 AND transaction_id=$2`, string(f.source.TenantID), started.TransactionID); err != nil {
					t.Fatal("change original fixture custody", err)
				}
			}
			tenant, user, origin, callbackID := f.source.TenantID, f.source.UserID, started.TransactionID, result.CommandID
			if scenario.tenant != "" {
				tenant = scenario.tenant
			}
			if scenario.user != "" {
				user = scenario.user
			}
			if scenario.origin != "" {
				origin = scenario.origin
			}
			if scenario.callback != "" {
				callbackID = scenario.callback
			}
			got, err := f.service.loadFirstPasswordOrigin(f.ctx, oauthConsumptionSQLWork{tx}, tenant, user, origin, callbackID)
			firstPasswordOriginRefused(t, got, err)
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	f.assertUnchangedSource(t)
}

func firstPasswordOriginFixture(t *testing.T) *reauthenticationNative {
	t.Helper()
	f := reauthenticationNativeFixture(t)
	reauthenticationInstall(t, f.ctx, f.pool, ReauthenticationConsumptionMigrationSource{Schema: f.config.Schema, Version: 100, ValidationVersion: 101}, 100)
	f.config.RetainFirstPasswordOrigin = true
	service, err := NewReauthenticationService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.service = service
	return f
}

func firstPasswordOriginBegin(t *testing.T, f *reauthenticationNative) pgx.Tx {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			t.Error("rollback original custody fixture", err)
		}
	})
	return tx
}

func firstPasswordOriginRefused(t *testing.T, got reauthenticationBinding, err error) {
	t.Helper()
	if err == nil || !reflect.DeepEqual(got, reauthenticationBinding{}) {
		t.Fatal("unavailable or changed origin yielded native provenance", err)
	}
}
