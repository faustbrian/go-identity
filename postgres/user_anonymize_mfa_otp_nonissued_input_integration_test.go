//go:build integration

package postgres

import (
	"encoding/base64"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// Kernel storage witness only: existing terminal writer authors a native
// denied receipt before preparation start. No counter producer/session is run.
func TestMFAOTPNonissuedInputBorrowedStageRollbackRetry(t *testing.T) {
	ctx, pool, scope, _, _ := totpEnrollmentOutputDatabase(t)
	c, _, id, o := mfaOTPNonissuedInputFixtureFor(t, scope)
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(id))
	install := func(history []migrations.Migration) {
		t.Helper()
		for _, step := range history {
			if step.TransactionMode() == migrations.TransactionModeNone {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal(err)
				}
				continue
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, step.UpSQL()); err != nil {
				_ = rollbackPreparation(tx)
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	direct, err := (UserAnonymizeMFADirectOriginAttributionMigrationSource{Version: 40, ValidationVersion: 41, IndexVersion: 42}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	install(direct)
	history, err := (UserAnonymizeMFAOTPNonissuedInputMigrationSource{Version: 43, ValidationVersion: 44}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	install(history)
	// Install the original immutable subject+wrapper together, as the real
	// preparation first-write owner does; no historical subject enrollment.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,'identity.mfa.otp-verify',$3,1,$4);
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 preparation_profile,preparation_declaration,mfa_direct_origin_subject_id)
 VALUES($1,$2,'identity.mfa.otp-verify','pending',1,1,$1,clock_timestamp()+interval '1 minute',now(),now(),now(),4,$5,$6);`,
		pgx.QueryExecModeSimpleProtocol, key, string(scope.TenantID), o.fingerprint, o.scope, o.declaration, string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	b, op, err := decodeObservedScope(o.scope)
	if err != nil {
		t.Fatal(err)
	}
	q := claimRequest{commandID: id, tenant: scope.TenantID, purpose: mfaOTPInputPurpose, safeFields: o.scope, feature: op}
	var owner [16]byte
	copy(owner[:], key)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	result := featureOutcome(b, op, identity.CommitOutcomeNotCommitted, 0)
	if err := terminalizeJournal(ctx, tx, q, journalReservation{disposition: journalOwned, generation: 1}, owner, result, "denied"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE identity.commands SET command_plan=$2 WHERE command_id=$1 AND command_plan IS NULL`, key, o.plan); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	selection := UserAnonymizeMFAOTPInputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7}
	snapshot := func(tx pgx.Tx) (string, bool) {
		t.Helper()
		var retained string
		var wrapped bool
		if err := tx.QueryRow(ctx, `SELECT encode(sha256(convert_to((to_jsonb(c)-ARRAY['preparation_declaration','mfa_otp_nonissued_input_erased_cascade_id','mfa_otp_nonissued_input_erased_generation'])::text,'UTF8')),'hex'),preparation_declaration<>command_plan FROM identity.commands c WHERE command_id=$1`, key).Scan(&retained, &wrapped); err != nil {
			t.Fatal(err)
		}
		return retained, wrapped
	}
	for _, commit := range []bool{false, true, true} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		before, _ := snapshot(tx)
		got, err := c.StageUserAnonymizeMFAOTPNonissuedInputErasure(ctx, tx, scope, id, selection)
		if err != nil || got.Status != UserAnonymizeMFAOTPInputStaged {
			t.Fatal("stage terminal nonissued input", got.Status, err)
		}
		after, wrapped := snapshot(tx)
		if after != before || wrapped {
			t.Fatal("disposal changed original custody or retained wrapper")
		}
		if commit {
			err = tx.Commit(ctx)
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
		check, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(check) })
		_, wrapped = snapshot(check)
		if wrapped == commit {
			t.Fatal("rollback/commit did not preserve original disposition")
		}
		var usable bool
		if err := check.QueryRow(ctx, `SELECT true`).Scan(&usable); err != nil || !usable {
			t.Fatal("borrowed transaction unusable", err)
		}
		_ = check.Rollback(ctx)
	}
}
