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

// The retained enrollment supplies an unrelated command/output and the exact
// pending MFA admission. Added rows reproduce native replacement lineage, not
// MFA generation, proof verification or encryption.
func totpReplacementOutputDatabase(t *testing.T) (context.Context, *database.Pool, UserAnonymizeCascadeScope, identity.Command) {
	t.Helper()
	ctx, pool, scope, enrollment, plan := totpEnrollmentOutputDatabase(t)
	enrolled, _ := enrollment.Feature()
	spec := enrolled
	spec.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.factor-update", SchemaID: "mfa-factor-update", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	spec.Binding.RecordID, spec.Binding.ActorID = string(scope.UserID), identity.ActorID(scope.UserID)
	var err error
	spec.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Binding.CorrelationID = string(spec.Binding.CommandID)
	successor, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields = []identity.FeatureField{
		{Name: "factor.action", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 3}},
		{Name: "factor.target", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: enrolled.Binding.RecordID}},
		{Name: "factor.replacement", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(successor)}},
	}
	command := featureCodecCommand(t, spec)
	plan.Feature = &FeatureRegistration{Contributor: plan.Feature.Contributor, Operation: spec.Operation}
	plan.SubjectType = "user"
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.updated.v1", BeforeVersion: 2, AfterVersion: 3}
	plan.Audits[0].EventType = spec.Operation.OperationID
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, q.canonical)
	encoded, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	result, err := encodeJournalResult(q, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "replacement-output-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 2, AfterVersion: 3}})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.totp_factors
 ADD COLUMN replaces_factor_id text COLLATE "C", ADD COLUMN replaces_version identity.version;
CREATE TABLE identity_mfa.factor_update_effects (
 tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,command_id bytea NOT NULL,
 purpose text COLLATE "C" NOT NULL,factor_id text COLLATE "C" NOT NULL,
 before_version identity.version NOT NULL,after_version identity.version NOT NULL,
 before_authority identity.version NOT NULL,after_authority identity.version NOT NULL,
 proof_id text COLLATE "C" NOT NULL,action smallint NOT NULL,replacement_factor_id text COLLATE "C",
 PRIMARY KEY(tenant_id,command_id));
CREATE TABLE identity_mfa.factor_verifications (
 tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,
 proof_id text COLLATE "C" PRIMARY KEY,used_command_id bytea,used_purpose text COLLATE "C");
CREATE TABLE identity_mfa.recovery_sets (
 tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,
 set_id text COLLATE "C" NOT NULL,factor_id text COLLATE "C" NOT NULL,code_count smallint NOT NULL,
 state smallint NOT NULL,created_purpose text COLLATE "C" NOT NULL,created_command_id bytea NOT NULL,
 PRIMARY KEY(tenant_id,set_id),UNIQUE(tenant_id,created_purpose,created_command_id));
CREATE TABLE identity_mfa.recovery_codes (
 tenant_id identity.directory_id NOT NULL,set_id text COLLATE "C" NOT NULL,code_index smallint NOT NULL,
 digest bytea NOT NULL,PRIMARY KEY(tenant_id,set_id,code_index));
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.factor-update',$3,1,$4);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.mfa.factor-update','committed',3,3,$1,now(),now(),now(),now(),1,'committed',$5,now(),$6,4,2,2,decode(repeat('5b',64),'hex'),$6);
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,encrypted_secret,created_purpose,created_command_id,replaces_factor_id,replaces_version)
 VALUES($2,$7,$8,1,decode(repeat('1a',64),'hex'),'identity.mfa.factor-update',$1,$9,3);
INSERT INTO identity_mfa.factor_update_effects
 VALUES($2,$7,$1,'identity.mfa.factor-update',$9,2,3,2,2,'replacement-output-proof',3,$8);
INSERT INTO identity_mfa.factor_verifications VALUES($2,$7,'replacement-output-proof',$1,'identity.mfa.factor-update');
INSERT INTO identity_mfa.recovery_sets VALUES($2,$7,$8,$8,2,1,'identity.mfa.factor-update',$1);
INSERT INTO identity_mfa.recovery_codes VALUES($2,$8,0,decode(repeat('31',32),'hex')),($2,$8,1,decode(repeat('32',32),'hex'));
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES('totp-output',$2,$7,'user','POST','identity.mfa.factor-update',decode(repeat('14',32),'hex'),$1,$3,1,$4,
 decode(repeat('15',32),'hex'),decode(repeat('16',64),'hex'));`,
		pgx.QueryExecModeSimpleProtocol, key, string(scope.TenantID), fingerprint[:], q.safeFields, result, encoded,
		string(scope.UserID), string(successor), enrolled.Binding.RecordID); err != nil {
		t.Fatal("populate original native replacement lineage", err)
	}
	return ctx, pool, scope, command
}

func TestUserAnonymizeTOTPReplacementOutputNativeCustody(t *testing.T) {
	ctx, pool, scope, command := totpReplacementOutputDatabase(t)
	spec, _ := command.Feature()
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	selection := UserAnonymizeTOTPReplacementOutputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7}
	read := func(reader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) (string, bool) {
		t.Helper()
		var snapshot string
		var output bool
		if err := reader.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['totp_replacement_output_erased_cascade_id','totp_replacement_output_erased_generation']
  -CASE WHEN command_id=$1 THEN ARRAY['preparation_ciphertext','preparation_ciphertext_generation'] ELSE ARRAY[]::text[] END ORDER BY command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity.request_key_mappings r),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.totp_factors f),
 (SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id) FROM identity_mfa.factor_update_effects e),
 (SELECT jsonb_agg(to_jsonb(v) ORDER BY proof_id) FROM identity_mfa.factor_verifications v),
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY set_id) FROM identity_mfa.recovery_sets s),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY set_id,code_index) FROM identity_mfa.recovery_codes r),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id) FROM identity.user_anonymize_cascades a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY ordinal) FROM identity.user_anonymize_consumers m))::text,
 (SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1)`, key).Scan(&snapshot, &output); err != nil {
			t.Fatal("observe original and unrelated custody", err)
		}
		return snapshot, output
	}
	before, output := read(pool.Raw())
	if !output {
		t.Fatal("fixture did not retain generated replacement output")
	}
	history, err := (UserAnonymizeTOTPReplacementOutputMigrationSource{Version: 22, ValidationVersion: 23}).Load(ctx)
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
			t.Fatal("install populated native replacement output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='identity.commands'::regclass
 AND conname='identity_totp_replacement_output_disposition_shape'`).Scan(&validated); err != nil || validated != (i == 1) {
			t.Fatal("expansion and validation did not commit separately", err)
		}
		if snapshot, output := read(pool.Raw()); snapshot != before || !output {
			t.Fatal("migration changed original or unrelated custody")
		}
	}
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	stage := func(t *testing.T, tx pgx.Tx, want UserAnonymizeTOTPReplacementOutputStatus) {
		t.Helper()
		got, err := StageUserAnonymizeTOTPReplacementOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err != nil || got.Status != want {
			t.Fatal("exact admitted original replacement output disposition", got.Status, err)
		}
	}
	t.Run("hold precedes protected inspection", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3;
 ALTER TABLE identity_mfa.totp_factors RENAME TO inaccessible_totp_factors`); err != nil {
			t.Fatal(err)
		}
		stage(t, tx, UserAnonymizeTOTPReplacementOutputHeld)
	})
	t.Run("stale or foreign admission cannot dispose", func(t *testing.T) {
		for _, mutate := range []func(*UserAnonymizeCascadeScope, *UserAnonymizeTOTPReplacementOutputSelection){
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeTOTPReplacementOutputSelection) {
				s.UserID = "other-user"
			},
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeTOTPReplacementOutputSelection) {
				s.TenantID = "other-tenant"
			},
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeTOTPReplacementOutputSelection) { s.Generation++ },
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeTOTPReplacementOutputSelection) {
				s.Contract.Version++
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeTOTPReplacementOutputSelection) {
				s.RetentionPolicyVersion++
			},
		} {
			tx := begin(t)
			foreignScope, foreignSelection := scope, selection
			mutate(&foreignScope, &foreignSelection)
			if got, err := StageUserAnonymizeTOTPReplacementOutputErasure(ctx, tx, foreignScope, spec.Binding.CommandID, foreignSelection); err == nil || got != (UserAnonymizeTOTPReplacementOutputResult{}) {
				t.Fatal("foreign admission changed generated output", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("missing or non-TOTP original is absent", func(t *testing.T) {
		for _, mutation := range []string{
			`DELETE FROM identity_mfa.totp_factors WHERE created_purpose='identity.mfa.factor-update'`,
			`UPDATE identity_mfa.totp_factors SET user_id='other-user' WHERE created_purpose='identity.mfa.factor-update'`,
		} {
			tx := begin(t)
			if _, err := tx.Exec(ctx, mutation); err != nil {
				t.Fatal(err)
			}
			stage(t, tx, UserAnonymizeTOTPReplacementOutputAbsent)
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("wrong action or inconsistent native lineage denies", func(t *testing.T) {
		for _, mutation := range []string{
			`UPDATE identity_mfa.factor_update_effects SET action=1`,
			`UPDATE identity_mfa.factor_update_effects SET after_version=4`,
			`UPDATE identity_mfa.factor_update_effects SET after_authority=3`,
			`UPDATE identity_mfa.factor_update_effects SET replacement_factor_id='unrelated-factor'`,
			`UPDATE identity_mfa.totp_factors SET replaces_version=4 WHERE created_purpose='identity.mfa.factor-update'`,
			`UPDATE identity_mfa.recovery_sets SET factor_id='unrelated-factor'`,
			`UPDATE identity_mfa.factor_verifications SET used_purpose='identity.mfa.recovery-regenerate'`,
			`DELETE FROM identity_mfa.recovery_codes WHERE code_index=0`,
		} {
			tx := begin(t)
			if _, err := tx.Exec(ctx, mutation); err != nil {
				t.Fatal(err)
			}
			if got, err := StageUserAnonymizeTOTPReplacementOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection); err == nil || got != (UserAnonymizeTOTPReplacementOutputResult{}) {
				t.Fatal("non-original native custody became a disposal report", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("historical revoked factor still attributes original output", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity_mfa.totp_factors SET state=3,encrypted_secret=NULL;
 UPDATE identity_mfa.recovery_sets SET state=3`); err != nil {
			t.Fatal(err)
		}
		revoked, _ := read(tx)
		stage(t, tx, UserAnonymizeTOTPReplacementOutputStaged)
		if snapshot, output := read(tx); snapshot != revoked || output {
			t.Fatal("disposal depended on live authority or rewrote native history")
		}
	})
	t.Run("rollback and identical re-entry preserve all other custody", func(t *testing.T) {
		tx := begin(t)
		stage(t, tx, UserAnonymizeTOTPReplacementOutputStaged)
		stage(t, tx, UserAnonymizeTOTPReplacementOutputStaged)
		if snapshot, output := read(tx); snapshot != before || output {
			t.Fatal("disposition changed retained original or unrelated custody")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if snapshot, output := read(pool.Raw()); snapshot != before || !output {
			t.Fatal("rollback lost output or altered retained custody")
		}
	})
	t.Run("duplicate and hold writers serialize", func(t *testing.T) {
		tx := begin(t)
		stage(t, tx, UserAnonymizeTOTPReplacementOutputStaged)
		for _, action := range []string{"duplicate", "hold"} {
			other := begin(t)
			if _, err := other.Exec(ctx, `SET LOCAL lock_timeout='50ms'`); err != nil {
				t.Fatal(err)
			}
			var err error
			if action == "duplicate" {
				_, err = StageUserAnonymizeTOTPReplacementOutputErasure(ctx, other, scope, spec.Binding.CommandID, selection)
			} else {
				_, err = other.Exec(ctx, `UPDATE identity.users SET legal_hold=true WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID))
			}
			if err == nil {
				t.Fatal("duplicate worker or hold escaped admitted user lock")
			}
			if err := other.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("commit and retry retain receipt without regenerated output", func(t *testing.T) {
		for range 2 {
			tx := begin(t)
			stage(t, tx, UserAnonymizeTOTPReplacementOutputStaged)
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if snapshot, output := read(pool.Raw()); snapshot != before || output {
				t.Fatal("commit or retry changed retained original or unrelated custody")
			}
		}
		tx := begin(t)
		q, err := prepareClaim(command, [32]byte{1})
		if err != nil {
			t.Fatal(err)
		}
		d, err := lockCommandClaim(ctx, tx, q, claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}})
		if err != nil || d != claimReplay {
			t.Fatal("original claim replay changed", d, err)
		}
		reserved, err := reservePreparationJournal(ctx, tx, q, d, [16]byte{4}, time.Minute, 4)
		if err != nil || reserved.journal.disposition != journalTerminal || reserved.generate || len(reserved.output) != 0 || reserved.outputGeneration != 0 || reserved.journal.result == nil || reserved.journal.result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("original terminal replay regenerated or lost receipt", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		for _, mutation := range []string{
			`preparation_ciphertext=decode('01','hex'),preparation_ciphertext_generation=2`,
			`totp_replacement_output_erased_cascade_id=NULL,totp_replacement_output_erased_generation=NULL`,
			`totp_replacement_output_erased_generation=2`, `preparation_started_generation=3`, `command_plan=decode('a0','hex')`,
		} {
			tx := begin(t)
			_, err := tx.Exec(ctx, `UPDATE identity.commands SET `+mutation+` WHERE command_id=$1`, key)
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" {
				t.Fatal("database allowed resurrection or original custody rewrite", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}
