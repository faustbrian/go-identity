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

// This kernel fixture uses native creation-origin keys and real encoded command
// custody. Its opaque ciphertext cannot generate codes or authenticate a user;
// the native MFA service journey is exercised by its owning module.
func recoveryRegenerationOutputDatabase(t *testing.T) (context.Context, *database.Pool, UserAnonymizeCascadeScope, identity.Command) {
	t.Helper()
	ctx, pool, scope, _, _ := otpEnrollmentOutputDatabase(t)
	spec := featureCodecSpec()
	spec.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.recovery-regenerate", SchemaID: "mfa-recovery-regenerate", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	spec.Binding.TenantID, spec.Binding.UserID = scope.TenantID, scope.UserID
	spec.Binding.ActorID, spec.Binding.ActorKind = identity.ActorID(scope.UserID), "user"
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	spec.Binding.RecordID = string(scope.UserID)
	var err error
	spec.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields = []identity.FeatureField{
		{Name: "factor.before", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 2}},
		{Name: "factor.after", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 3}},
		{Name: "recovery.set", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(spec.Binding.CommandID)}},
	}
	command := featureCodecCommand(t, spec)
	_, _, plan := featurePlanFixture(t)
	plan.Feature = &FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
	plan.Contributors[3] = plan.Feature.Contributor
	plan.Contributors = append(plan.Contributors, (&commandCounterProbe{}).Descriptor())
	plan.SubjectType = "user"
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{3}}
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.recovery-regenerated.v1", BeforeVersion: 2, AfterVersion: 3}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = spec.Operation.OperationID, "protected"
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, q.canonical)
	encoded, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal("encode original regeneration declaration", err)
	}
	if _, err := decodeFeaturePlan(spec.Binding, fingerprint, encoded); err != nil {
		t.Fatal("decode original regeneration declaration", err)
	}
	result, err := encodeJournalResult(q, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "regeneration-output-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 2, AfterVersion: 3}})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	// The native recovery_sets origin is UNIQUE(tenant, purpose, command), from
	// mfa/postgres/recovery_migrations.go. Include retained digest/history rows so
	// generated-output disposal cannot silently stand in for factor cleanup.
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE identity_mfa.recovery_sets (
 tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,
 set_id text COLLATE "C" NOT NULL,factor_id text COLLATE "C" NOT NULL,
 set_version identity.version NOT NULL,row_version identity.version NOT NULL,
 state smallint NOT NULL,code_count smallint NOT NULL,key_version bigint NOT NULL,
 created_command_id bytea NOT NULL CHECK(octet_length(created_command_id)=16),
 created_purpose text COLLATE "C" NOT NULL,created_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,set_id),UNIQUE(tenant_id,created_purpose,created_command_id),
 FOREIGN KEY(tenant_id,created_purpose,created_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id));
CREATE TABLE identity_mfa.recovery_codes (
 tenant_id identity.directory_id NOT NULL,set_id text COLLATE "C" NOT NULL,code_index smallint NOT NULL,
 digest bytea NOT NULL CHECK(octet_length(digest)=32),consumed_command_id bytea,
 consumed_purpose text COLLATE "C",consumed_at timestamptz,
 PRIMARY KEY(tenant_id,set_id,code_index),UNIQUE(tenant_id,set_id,digest),
 FOREIGN KEY(tenant_id,set_id) REFERENCES identity_mfa.recovery_sets(tenant_id,set_id));
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.recovery-regenerate',$3,1,$4);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.mfa.recovery-regenerate','committed',3,3,$1,now(),now(),now(),now(),1,'committed',$5,now(),$6,4,2,2,decode(repeat('7b',64),'hex'),$6);
INSERT INTO identity_mfa.recovery_sets(tenant_id,user_id,set_id,factor_id,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
 VALUES($2,$7,$8,'retained-factor',3,1,2,2,1,$1,'identity.mfa.recovery-regenerate',now());
INSERT INTO identity_mfa.recovery_codes(tenant_id,set_id,code_index,digest)
 VALUES($2,$8,0,decode(repeat('31',32),'hex')),($2,$8,1,decode(repeat('32',32),'hex'));
INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES('regeneration-output',decode(repeat('07',32),'hex'));
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES('regeneration-output',$2,$7,'user','POST','identity.mfa.recovery-regenerate',decode(repeat('08',32),'hex'),$1,$3,1,$4,
 decode(repeat('09',32),'hex'),decode(repeat('0a',64),'hex'))`,
		pgx.QueryExecModeSimpleProtocol, key, string(scope.TenantID), fingerprint[:], q.safeFields, result, encoded,
		string(scope.UserID), string(spec.Binding.CommandID)); err != nil {
		t.Fatal("populate original regeneration and retained request input", err)
	}
	return ctx, pool, scope, command
}

func TestUserAnonymizeRecoveryRegenerationOutputNativeCustody(t *testing.T) {
	ctx, pool, scope, command := recoveryRegenerationOutputDatabase(t)
	spec, _ := command.Feature()
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	selection := UserAnonymizeRecoveryRegenerationOutputSelection{Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7}
	previous, err := (UserAnonymizeOTPEnrollmentOutputMigrationSource{Version: 18, ValidationVersion: 19}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range previous {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install earlier OTP output disposition", err)
		}
	}
	read := func(reader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) (string, bool) {
		t.Helper()
		var snapshot string
		var output bool
		if err := reader.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(CASE WHEN c.command_id=$1 THEN to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
 'recovery_regeneration_output_erased_cascade_id','recovery_regeneration_output_erased_generation'] ELSE
 to_jsonb(c)-ARRAY['recovery_regeneration_output_erased_cascade_id','recovery_regeneration_output_erased_generation'] END ORDER BY command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY namespace,command_id) FROM identity.request_key_mappings r),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.otp_factors f),
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY set_id) FROM identity_mfa.recovery_sets s),
 (SELECT jsonb_agg(to_jsonb(d) ORDER BY set_id,code_index) FROM identity_mfa.recovery_codes d),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id) FROM identity.user_anonymize_cascades a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY ordinal) FROM identity.user_anonymize_consumers m))::text,
 (SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1)`, key).Scan(&snapshot, &output); err != nil {
			t.Fatal("observe original journal, claims, request inputs, native rows and adjacent output", err)
		}
		return snapshot, output
	}
	before, output := read(pool.Raw())
	if !output {
		t.Fatal("original generated output is missing from fixture")
	}
	history, err := (UserAnonymizeRecoveryRegenerationOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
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
			t.Fatal("append populated regeneration output migration", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='identity.commands'::regclass
 AND conname='identity_recovery_regeneration_output_disposition_shape'`).Scan(&validated); err != nil || validated != (i == 1) {
			t.Fatal("expansion and validation must commit separately", validated, err)
		}
		if snapshot, output := read(pool.Raw()); snapshot != before || !output {
			t.Fatal("migration changed populated original custody")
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
	stage := func(t *testing.T, tx pgx.Tx, want UserAnonymizeRecoveryRegenerationOutputStatus) {
		t.Helper()
		got, err := StageUserAnonymizeRecoveryRegenerationOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err != nil || got.Status != want {
			t.Fatal("exact admitted regeneration disposition", got, err)
		}
	}
	t.Run("dormant marker preserves live output custody", func(t *testing.T) {
		for _, mutation := range []string{
			`preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL`,
			`recovery_regeneration_output_erased_cascade_id='000000000000000000001A',recovery_regeneration_output_erased_generation=1`,
			`recovery_regeneration_output_erased_cascade_id='000000000000000000001A'`,
		} {
			tx := begin(t)
			_, err := tx.Exec(ctx, `UPDATE identity.commands SET `+mutation+` WHERE command_id=$1`, key)
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" {
				t.Fatal("dormant disposition weakened original live custody", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("current hold and release use the same frozen cascade", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3`); err != nil {
			t.Fatal(err)
		}
		held, _ := read(tx)
		stage(t, tx, UserAnonymizeRecoveryRegenerationOutputHeld)
		if snapshot, output := read(tx); snapshot != held || !output {
			t.Fatal("held consumer changed original output or custody")
		}
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3,privacy_epoch=3`); err != nil {
			t.Fatal(err)
		}
		released, _ := read(tx)
		admission, err := LockUserAnonymizeConsumerAdmission(ctx, tx, scope, UserAnonymizeConsumerSelection{
			ID: anonymizeFactorOwner, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err != nil || admission.Held || admission.HoldVersion != 3 {
			t.Fatal("released current owner did not admit original cascade", err)
		}
		stage(t, tx, UserAnonymizeRecoveryRegenerationOutputStaged)
		if snapshot, output := read(tx); snapshot != released || output {
			t.Fatal("released disposition changed more than generated output")
		}
	})
	t.Run("hold precedes protected native inspection", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3;
 ALTER TABLE identity_mfa.recovery_sets RENAME TO inaccessible_recovery_sets`); err != nil {
			t.Fatal(err)
		}
		stage(t, tx, UserAnonymizeRecoveryRegenerationOutputHeld)
	})
	t.Run("mismatched admission never changes custody", func(t *testing.T) {
		for _, mutate := range []func(*UserAnonymizeCascadeScope, *UserAnonymizeRecoveryRegenerationOutputSelection){
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeRecoveryRegenerationOutputSelection) {
				s.UserID = "other-user"
			},
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeRecoveryRegenerationOutputSelection) {
				s.TenantID = "other-tenant"
			},
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeRecoveryRegenerationOutputSelection) {
				s.Generation++
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeRecoveryRegenerationOutputSelection) {
				s.Contract.Version++
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeRecoveryRegenerationOutputSelection) {
				s.Contract.Fingerprint[0] ^= 0x80
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeRecoveryRegenerationOutputSelection) {
				s.RetentionPolicyVersion++
			},
		} {
			tx := begin(t)
			foreignScope, foreignSelection := scope, selection
			mutate(&foreignScope, &foreignSelection)
			got, err := StageUserAnonymizeRecoveryRegenerationOutputErasure(ctx, tx, foreignScope, spec.Binding.CommandID, foreignSelection)
			if err == nil || got != (UserAnonymizeRecoveryRegenerationOutputResult{}) {
				t.Fatal("foreign admission returned actionable disposition", got, err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if snapshot, output := read(pool.Raw()); snapshot != before || !output {
				t.Fatal("foreign admission changed original custody")
			}
		}
	})
	t.Run("wrong native owner cannot substitute", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity_mfa.recovery_sets SET user_id='other-user'`); err != nil {
			t.Fatal(err)
		}
		foreign, _ := read(tx)
		got, err := StageUserAnonymizeRecoveryRegenerationOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err == nil || got != (UserAnonymizeRecoveryRegenerationOutputResult{}) {
			t.Fatal("foreign native set masked inconsistent owned command custody", got, err)
		}
		if snapshot, output := read(tx); snapshot != foreign || !output {
			t.Fatal("foreign native subject changed original custody")
		}
	})
	t.Run("missing and adjacent enrollment origins are absent", func(t *testing.T) {
		tx := begin(t)
		missing, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		var adjacent string
		if err := tx.QueryRow(ctx, `SELECT rtrim(translate(encode(command_id,'base64'),'+/','-_'),'=')
 FROM identity.commands WHERE purpose='identity.mfa.enable'`).Scan(&adjacent); err != nil {
			t.Fatal(err)
		}
		for _, original := range []identity.CommandID{missing, identity.CommandID(adjacent)} {
			got, err := StageUserAnonymizeRecoveryRegenerationOutputErasure(ctx, tx, scope, original, selection)
			if err != nil || got.Status != UserAnonymizeRecoveryRegenerationOutputAbsent {
				t.Fatal("missing or adjacent enrollment became regeneration custody", got, err)
			}
		}
		if snapshot, output := read(tx); snapshot != before || !output {
			t.Fatal("absent original changed target or adjacent output")
		}
	})
	t.Run("native set version must match original receipt", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity_mfa.recovery_sets SET set_version=2`); err != nil {
			t.Fatal(err)
		}
		foreign, _ := read(tx)
		got, err := StageUserAnonymizeRecoveryRegenerationOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err == nil || got != (UserAnonymizeRecoveryRegenerationOutputResult{}) {
			t.Fatal("different native set version substituted original receipt", got, err)
		}
		if snapshot, output := read(tx); snapshot != foreign || !output {
			t.Fatal("mismatched native version changed original custody")
		}
	})
	t.Run("retired original retains attribution", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity_mfa.recovery_sets SET state=3`); err != nil {
			t.Fatal(err)
		}
		retired, _ := read(tx)
		stage(t, tx, UserAnonymizeRecoveryRegenerationOutputStaged)
		if snapshot, output := read(tx); snapshot != retired || output {
			t.Fatal("retired set lost history or retained its generated output")
		}
	})
	t.Run("earlier OTP disposition still works after combined rollout", func(t *testing.T) {
		tx := begin(t)
		var adjacent string
		if err := tx.QueryRow(ctx, `SELECT rtrim(translate(encode(command_id,'base64'),'+/','-_'),'=')
 FROM identity.commands WHERE purpose='identity.mfa.enable'`).Scan(&adjacent); err != nil {
			t.Fatal(err)
		}
		got, err := StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, tx, scope, identity.CommandID(adjacent),
			UserAnonymizeOTPEnrollmentOutputSelection{Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion})
		if err != nil || got.Status != UserAnonymizeOTPEnrollmentOutputStaged {
			t.Fatal("regeneration migration broke the earlier OTP disposition", err)
		}
		if _, output := read(tx); !output {
			t.Fatal("OTP disposition changed adjacent regeneration output")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("borrowed rollback restores exact original", func(t *testing.T) {
		tx := begin(t)
		stage(t, tx, UserAnonymizeRecoveryRegenerationOutputStaged)
		stage(t, tx, UserAnonymizeRecoveryRegenerationOutputStaged)
		if snapshot, output := read(tx); snapshot != before || output {
			t.Fatal("provisional erasure changed retained original custody")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if snapshot, output := read(pool.Raw()); snapshot != before || !output {
			t.Fatal("rollback failed to restore original generated output")
		}
	})
	t.Run("committed exact retry retains original terminal receipt", func(t *testing.T) {
		for range 2 {
			tx := begin(t)
			stage(t, tx, UserAnonymizeRecoveryRegenerationOutputStaged)
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if snapshot, output := read(pool.Raw()); snapshot != before || output {
				t.Fatal("commit or retry changed original input, declaration, native history or adjacent output")
			}
		}
		tx := begin(t)
		q, err := prepareClaim(command, [32]byte{1})
		if err != nil {
			t.Fatal(err)
		}
		d, err := lockCommandClaim(ctx, tx, q, claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}})
		if err != nil || d != claimReplay {
			t.Fatal("original claim lost terminal replay", d, err)
		}
		reserved, err := reservePreparationJournal(ctx, tx, q, d, [16]byte{4}, time.Minute, 4)
		if err != nil || reserved.journal.disposition != journalTerminal || reserved.generate || len(reserved.output) != 0 || reserved.outputGeneration != 0 ||
			reserved.journal.result == nil || reserved.journal.result.Outcome != identity.CommitOutcomeCommitted || reserved.journal.result.Feature == nil ||
			*reserved.journal.result.Feature != (identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 2, AfterVersion: 3}) {
			t.Fatal("terminal journal replay lost original receipt or regenerated erased output", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		for _, mutation := range []string{
			`preparation_ciphertext=decode('01','hex'),preparation_ciphertext_generation=2`,
			`recovery_regeneration_output_erased_cascade_id=NULL,recovery_regeneration_output_erased_generation=NULL`,
			`recovery_regeneration_output_erased_generation=2`,
			`preparation_started_generation=3`,
			`preparation_declaration=decode('a0','hex')`,
			`command_plan=decode('a0','hex')`,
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
