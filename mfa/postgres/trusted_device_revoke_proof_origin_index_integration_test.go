//go:build integration

package mfapostgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// Storage/migration custody only, not authentic factor evidence or a privacy
// completion witness. Genuine native Reference RED is recorded separately.
func TestTrustedDeviceRevokeProofOriginIndexNativeRecoveryPostgres(t *testing.T) {
	ctx, pool, _ := newOAuthSigninFactorStore(t)
	history, err := trustedDeviceRevokeProofOriginIndexBase().Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[1:] {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install exact native factor/proof/use history", step.Name(), err)
		}
	}
	// This fixture also deletes the seeded factor in t.Cleanup, after
	// testing has cancelled t.Context(). Keep its bounded context alive
	// through that cleanup, after the dependent proof row is removed.
	factorFixture, stopFactorFixture := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(stopFactorFixture)
	seedForeignPasskeyChallengeFactor(t, factorFixture, pool, "tenant-a", "index-owner", time.Now().UTC().Truncate(time.Microsecond))
	var factor string
	if err := pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='index-owner'`).Scan(&factor); err != nil {
		t.Fatal(err)
	}
	proof, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	consumer, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []struct {
		id      identity.CommandID
		purpose string
	}{{proof, "identity.mfa.totp-verify"}, {consumer, "identity.mfa.trusted-device-revoke"}} {
		key := mustContinuationCommandBytes(string(command.id))
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a',$2,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, key, command.purpose); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, key, command.purpose); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record,used_command_id,used_purpose,used_at)
 VALUES($1,'tenant-a','index-owner',$2,1,1,$3,'identity.mfa.totp-verify',decode('01','hex'),$4,'identity.mfa.trusted-device-revoke',now())`,
		string(proof), factor, mustContinuationCommandBytes(string(proof)), mustContinuationCommandBytes(string(consumer))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := pool.Raw().Exec(cleanup, `DELETE FROM identity_mfa.factor_verifications WHERE tenant_id='tenant-a' AND user_id='index-owner'`); err != nil {
			t.Error(err)
		}
	})
	read := func() string {
		t.Helper()
		var digest string
		if err := pool.Raw().QueryRow(ctx, `SELECT md5(string_agg(to_jsonb(v)::text,'' ORDER BY proof_id)) FROM identity_mfa.factor_verifications v`).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	before := read()
	source := TrustedDeviceRevokeProofOriginIndexMigrationSource{Base: trustedDeviceRevokeProofOriginIndexBase(), Version: 12}
	all, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stage := all[len(all)-1]
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	// This fixture owns its database and applied the prior SQL directly, so
	// its default migration ledger is private to the index recovery test.
	runner, err := migrations.NewRunner(trustedDeviceRevokeStorageHistory{stage}, backend)
	if err != nil {
		t.Fatal(err)
	}
	// An unmanaged same-name object must fail rather than be adopted. Resolve
	// only this fixture-owned object's physical state before native recovery.
	if _, err := pool.Raw().Exec(ctx, stage.UpSQL()); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err == nil {
		t.Fatal("native runner silently adopted an unmanaged same-name index")
	}
	if _, err := pool.Raw().Exec(ctx, `DROP INDEX CONCURRENTLY identity_mfa.mfa_trusted_device_revoke_proof_origin`); err != nil {
		t.Fatal(err)
	}
	decision, err := migrations.NewRecovery(stage.Version(), stage.Checksum(), migrations.RecoveryMarkRolledBack)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := runner.Recover(ctx, decision); err != nil || result.Action() != migrations.RecoveryMarkRolledBack {
		t.Fatal("native checksum-bound dirty-history recovery failed", err)
	}
	if result, err := runner.Up(ctx); err != nil || len(result.Records()) != 1 {
		t.Fatal("native concurrent retry failed", err)
	}
	if result, err := runner.Up(ctx); err != nil || len(result.Records()) != 0 {
		t.Fatal("clean native replay recreated the index", err)
	}
	var valid, ready, nonunique bool
	var definition, predicate string
	if err := pool.Raw().QueryRow(ctx, `SELECT indisvalid,indisready,NOT indisunique,pg_get_indexdef(indexrelid),pg_get_expr(indpred,indrelid)
 FROM pg_index WHERE indexrelid='identity_mfa.mfa_trusted_device_revoke_proof_origin'::regclass`).Scan(&valid, &ready, &nonunique, &definition, &predicate); err != nil || !valid || !ready || !nonunique {
		t.Fatal("native recovery did not leave a valid nonunique index", err)
	}
	if read() != before {
		t.Fatal("index installation changed native signed proof or original use lineage")
	}
	t.Logf("valid=%t ready=%t nonunique=%t definition=%s predicate=%s", valid, ready, nonunique, definition, predicate)
}
