//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Kernel fixture with native completion key/subject/scope/version/send columns.
// It proves storage attribution, never OTP cryptography or session issuance;
// the descendant Reference composition owns proof with real native producers.
func mfaOTPInputDatabase(t *testing.T) (context.Context, *database.Pool, UserAnonymizeCascadeScope, identity.CommandID, []byte, CommandPlan) {
	t.Helper()
	ctx, pool, scope, _, _ := totpEnrollmentOutputDatabase(t)
	_, original, observed, plan := mfaOTPInputObservationFor(t, scope.TenantID, scope.UserID)
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	challenge, _ := base64.RawURLEncoding.Strict().DecodeString(plan.OTP.ChallengeID)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE identity_mfa.continuations (
 tenant_id identity.directory_id NOT NULL,continuation_id text COLLATE "C" NOT NULL,
 user_id identity.directory_id NOT NULL,state smallint NOT NULL,version identity.version NOT NULL,
 scope_digest bytea NOT NULL CHECK(octet_length(scope_digest)=32),otp_send_command_id bytea,
 otp_send_factor_id text COLLATE "C",PRIMARY KEY(tenant_id,continuation_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id));
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.otp-verify',$3,1,$4);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.mfa.otp-verify','committed',3,3,$1,now(),now(),now(),now(),1,'committed',$5,now(),$6,4,2,2,decode(repeat('5c',64),'hex'),$7);
INSERT INTO identity_mfa.continuations(tenant_id,continuation_id,user_id,state,version,scope_digest,otp_send_command_id,otp_send_factor_id)
 VALUES($2,$8,$9,3,2,$10,$11,'otp-input-factor');`, pgx.QueryExecModeSimpleProtocol,
		key, string(scope.TenantID), observed.fingerprint, observed.scope, observed.result, observed.plan, observed.declaration,
		string(plan.MFACompletion.ID), string(scope.UserID), plan.MFACompletion.ScopeDigest[:], challenge); err != nil {
		t.Fatal("populate original OTP completion and native continuation lineage", err)
	}
	return ctx, pool, scope, original, key, plan
}

func installMFAOTPInputMigration(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	history, err := (UserAnonymizeMFAOTPInputMigrationSource{Version: 30, ValidationVersion: 31}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, step := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			var pg *pgconn.PgError
			if errors.As(err, &pg) {
				t.Logf("migration SQL position=%d internal_position=%d context=%s internal_query=%s", pg.Position, pg.InternalPosition, pg.Where, pg.InternalQuery)
				if pg.Position > 0 {
					at := int(pg.Position) - 1
					t.Logf("migration syntax context=%s", step.UpSQL()[max(0, at-120):min(len(step.UpSQL()), at+120)])
				}
			}
			t.Fatal("install OTP input disposition migration", step.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='identity.commands'::regclass
 AND conname='identity_mfa_otp_input_disposition_shape'`).Scan(&validated); err != nil || validated != (i == 1) {
			t.Fatal("OTP input expansion/validation did not commit separately", validated, err)
		}
	}
}

func mfaOTPInputSnapshot(t *testing.T, ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, key []byte) (string, bool) {
	t.Helper()
	var snapshot string
	var wrapped bool
	if err := q.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['mfa_otp_input_erased_cascade_id','mfa_otp_input_erased_generation']
  -CASE WHEN command_id=$1 THEN ARRAY['preparation_declaration'] ELSE ARRAY[]::text[] END ORDER BY command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY continuation_id) FROM identity_mfa.continuations c),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id) FROM identity.user_anonymize_cascades a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY ordinal) FROM identity.user_anonymize_consumers m))::text,
 (SELECT preparation_declaration<>command_plan FROM identity.commands WHERE command_id=$1)`, key).Scan(&snapshot, &wrapped); err != nil {
		t.Fatal("observe original OTP command, output, receipt, claim, continuation and admission custody", err)
	}
	return snapshot, wrapped
}

func TestUserAnonymizeMFAOTPInputStageHoldsRollbackRetryAndReplay(t *testing.T) {
	ctx, pool, scope, original, key, _ := mfaOTPInputDatabase(t)
	before, wrapped := mfaOTPInputSnapshot(t, ctx, pool.Raw(), key)
	if !wrapped {
		t.Fatal("fixture did not retain original wrapped input")
	}
	installMFAOTPInputMigration(t, ctx, pool)
	if after, wrapped := mfaOTPInputSnapshot(t, ctx, pool.Raw(), key); after != before || !wrapped {
		t.Fatal("migration mutated populated custody")
	}
	selection := UserAnonymizeMFAOTPInputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	stage := func(tx pgx.Tx, want UserAnonymizeMFAOTPInputStatus) {
		t.Helper()
		got, err := StageUserAnonymizeMFAOTPInputErasure(ctx, tx, scope, original, selection)
		if err != nil || got.Status != want {
			t.Fatal("stage exact original OTP input", got.Status, err)
		}
	}
	// A hold prevents even reading the sensitive declaration or native lineage.
	tx := begin()
	if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3;
 ALTER TABLE identity.commands RENAME COLUMN preparation_declaration TO inaccessible_declaration;
 ALTER TABLE identity_mfa.continuations RENAME TO inaccessible_continuations`); err != nil {
		t.Fatal(err)
	}
	stage(tx, UserAnonymizeMFAOTPInputHeld)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	tx = begin()
	stage(tx, UserAnonymizeMFAOTPInputHeld)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	before, _ = mfaOTPInputSnapshot(t, ctx, pool.Raw(), key)
	tx = begin()
	stage(tx, UserAnonymizeMFAOTPInputStaged)
	if after, wrapped := mfaOTPInputSnapshot(t, ctx, tx, key); after != before || wrapped {
		t.Fatal("stage changed retained original/replay custody")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if after, wrapped := mfaOTPInputSnapshot(t, ctx, pool.Raw(), key); after != before || !wrapped {
		t.Fatal("rollback lost input or changed other custody")
	}
	tx = begin()
	stage(tx, UserAnonymizeMFAOTPInputStaged)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if after, wrapped := mfaOTPInputSnapshot(t, ctx, pool.Raw(), key); after != before || wrapped {
		t.Fatal("committed erasure changed replay or retained wrapper")
	}
	tx = begin()
	stage(tx, UserAnonymizeMFAOTPInputStaged)
	var safe []byte
	if err := tx.QueryRow(ctx, `SELECT safe_fields FROM identity.identity_command_id_claims WHERE command_id=$1`, key).Scan(&safe); err != nil {
		t.Fatal(err)
	}
	binding, operation, err := decodeObservedScope(safe)
	if err != nil {
		t.Fatal(err)
	}
	if binding.UserID != "" || binding.AnonymousFlowID == "" {
		t.Fatal("fixture lost anonymous public recovery scope")
	}
	claim := claimRequest{commandID: original, tenant: scope.TenantID, purpose: mfaOTPInputPurpose, feature: operation, safeFields: safe}
	replay, err := reservePreparationJournal(ctx, tx, claim, claimReplay, [16]byte{1}, time.Second, 4)
	if err != nil || replay.journal.disposition != journalTerminal || replay.journal.result == nil || replay.journal.result.Outcome != identity.CommitOutcomeCommitted || replay.generate || replay.output != nil {
		t.Fatal("input disposition changed terminal replay receipt/output or regenerated", err)
	}
}

func TestUserAnonymizeMFAOTPInputRejectsWrongNativeLineageAndAdmission(t *testing.T) {
	ctx, pool, scope, original, key, _ := mfaOTPInputDatabase(t)
	installMFAOTPInputMigration(t, ctx, pool)
	selection := UserAnonymizeMFAOTPInputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7}
	for _, mutation := range []string{
		`UPDATE identity_mfa.continuations SET scope_digest=decode(repeat('09',32),'hex')`,
		`UPDATE identity_mfa.continuations SET version=3`,
		`UPDATE identity_mfa.continuations SET state=2`,
		`UPDATE identity_mfa.continuations SET otp_send_command_id=decode(repeat('09',16),'hex')`,
		`DELETE FROM identity_mfa.continuations`,
	} {
		t.Run(mutation, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			if _, err := tx.Exec(ctx, mutation); err != nil {
				t.Fatal("prepare ordinary lineage failure", err)
			}
			got, err := StageUserAnonymizeMFAOTPInputErasure(ctx, tx, scope, original, selection)
			if !errors.As(err, new(identity.ConflictError)) || got != (UserAnonymizeMFAOTPInputResult{}) {
				t.Fatal("unproved native input lineage was admitted", got.Status, err)
			}
			var wrapped bool
			if err := tx.QueryRow(ctx, `SELECT preparation_declaration<>command_plan FROM identity.commands WHERE command_id=$1`, key).Scan(&wrapped); err != nil || !wrapped {
				t.Fatal("failure erased original input", err)
			}
		})
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	selection.Contract.Version++
	if got, err := StageUserAnonymizeMFAOTPInputErasure(ctx, tx, scope, original, selection); !errors.As(err, new(identity.ConflictError)) || got != (UserAnonymizeMFAOTPInputResult{}) {
		t.Fatal("changed frozen contract admitted disposal", err)
	}
}

func TestUserAnonymizeMFAOTPInputMigrationGuardsExactTransition(t *testing.T) {
	ctx, pool, scope, _, key, _ := mfaOTPInputDatabase(t)
	installMFAOTPInputMigration(t, ctx, pool)
	for _, test := range []struct {
		name, mutation string
		marked         bool
	}{
		{"unmarked declaration replacement", `UPDATE identity.commands SET preparation_declaration=command_plan WHERE command_id=$1`, false},
		{"declaration removal", `UPDATE identity.commands SET preparation_declaration=NULL WHERE command_id=$1`, false},
		{"wrong marker generation", `UPDATE identity.commands SET preparation_declaration=command_plan,mfa_otp_input_erased_cascade_id=$2,mfa_otp_input_erased_generation=2 WHERE command_id=$1`, false},
		{"changed output", `UPDATE identity.commands SET preparation_ciphertext=decode('02','hex'),preparation_declaration=command_plan,mfa_otp_input_erased_cascade_id=$2,mfa_otp_input_erased_generation=1 WHERE command_id=$1`, false},
		{"terminal marker removal", `UPDATE identity.commands SET mfa_otp_input_erased_cascade_id=NULL,mfa_otp_input_erased_generation=NULL WHERE command_id=$1`, true},
		{"terminal marker generation", `UPDATE identity.commands SET mfa_otp_input_erased_generation=2 WHERE command_id=$1`, true},
		{"terminal receipt mutation", `UPDATE identity.commands SET result=decode('a0','hex') WHERE command_id=$1`, true},
		{"terminal declaration replacement", `UPDATE identity.commands SET preparation_declaration=decode('a0','hex') WHERE command_id=$1`, true},
		{"terminal deletion", `DELETE FROM identity.commands WHERE command_id=$1`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			if test.marked {
				if _, err := tx.Exec(ctx, eraseUserAnonymizeMFAOTPInputSQL, string(scope.TenantID), key, string(scope.CascadeID), "1"); err != nil {
					t.Fatal("stage original terminal marker", err)
				}
			}
			args := []any{key}
			if !test.marked && test.name != "unmarked declaration replacement" && test.name != "declaration removal" {
				args = append(args, string(scope.CascadeID))
			}
			_, err = tx.Exec(ctx, test.mutation, args...)
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "23514" {
				t.Fatal("ordinary invalid storage transition escaped disposition guard", err)
			}
		})
	}
}
