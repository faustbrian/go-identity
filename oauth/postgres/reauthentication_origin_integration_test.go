//go:build integration

package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestReauthenticationNativeSelectedFirstPasswordOriginIsOriginal(t *testing.T) {
	fixture := reauthenticationNativeFixture(t)
	ctx := fixture.ctx
	config := fixture.config
	reauthenticationInstall(t, ctx, fixture.pool, ReauthenticationConsumptionMigrationSource{
		Schema: config.Schema, Version: 100, ValidationVersion: 101,
	}, 100)
	config.RetainFirstPasswordOrigin = true
	service, err := NewReauthenticationService(fixture.pool, config)
	if err != nil {
		t.Fatal("select native first-password proof origin", err)
	}
	start, err := service.Start(ctx, fixture.startRequest(t, "native-reauthentication-first-password-origin"))
	if err != nil {
		t.Fatal("start fresh OAuth flow", err)
	}
	callback := fixture.callback(t, start, "fresh")
	defer callback.Input.Destroy()
	result, err := service.Callback(ctx, callback)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native callback did not commit", result.Outcome, err)
	}
	var origin string
	var completed, pkceErased bool
	if err := fixture.pool.Raw().QueryRow(ctx, `SELECT p.origin_transaction_id,t.version=2,t.pkce_ciphertext IS NULL
 FROM onetap_oauth.reauthentication_records p
 JOIN onetap_oauth.transactions t ON t.tenant_id=p.tenant_id AND t.transaction_id=p.origin_transaction_id
 WHERE p.proof_id=$1`, string(result.Proof.Proof.ID)).Scan(&origin, &completed, &pkceErased); err != nil || origin != start.TransactionID || !completed || !pkceErased {
		t.Fatal("proof did not retain the exact originally completed transaction", err)
	}
	fixture.assertUnchangedSource(t)
}
