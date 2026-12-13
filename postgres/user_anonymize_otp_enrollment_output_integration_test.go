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

// This fixture proves the kernel's native row attribution and journal custody,
// not encryption, primary proof or the production MFA enrollment service.
func otpEnrollmentOutputDatabase(t *testing.T) (context.Context, *database.Pool, UserAnonymizeCascadeScope, identity.Command, CommandPlan) {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	preparation := PreparationMigrationSource{Base: privacy, Version: 12}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 13}
	counters := CounterPreparationMigrationSource{Base: admission, Version: 14}
	fence := UserAnonymizeFenceMigrationSource{Base: counters, Version: 15, ValidationVersion: 16}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 17})
	scope := UserAnonymizeCascadeScope{TenantID: "otp-output-tenant", UserID: "otp-output-user", CascadeID: "000000000000000000001A", Generation: 1}
	spec := featureCodecSpec()
	spec.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.enable", SchemaID: "mfa-enable", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	spec.Binding.TenantID, spec.Binding.UserID = scope.TenantID, scope.UserID
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	var err error
	spec.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	factor, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Binding.RecordID = string(factor)
	spec.Fields = []identity.FeatureField{{Name: "factor.method", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "otp"}}}
	command := featureCodecCommand(t, spec)
	_, _, plan := featurePlanFixture(t)
	plan.Feature = &FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
	plan.Contributors[3] = plan.Feature.Contributor
	plan.Contributors = append(plan.Contributors, (&commandCounterProbe{}).Descriptor())
	plan.SubjectType = "factor"
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{3}}
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = "identity.mfa.enable", "protected"
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, q.canonical)
	encoded, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal("encode original native enrollment plan", err)
	}
	if _, err := decodeFeaturePlan(spec.Binding, fingerprint, encoded); err != nil {
		t.Fatal("decode original native enrollment plan", err)
	}
	result, err := encodeJournalResult(q, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "otp-output-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	anonymize, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	anonymizeKey, _ := base64.RawURLEncoding.DecodeString(string(anonymize))
	manifest, err := freezeUserAnonymizeConsumers(testUserAnonymizeContracts())
	if err != nil {
		t.Fatal(err)
	}
	// The bounded origin key is the real native UNIQUE tuple from
	// mfa/postgres/otp_factor_migrations.go. Opaque bytes cannot enroll/authenticate.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA identity_mfa;
CREATE TABLE identity_mfa.otp_factors (
 tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,
 factor_id text COLLATE "C" NOT NULL,state smallint NOT NULL,
 identifier_id text,label text NOT NULL DEFAULT '',created_purpose text COLLATE "C" NOT NULL,
 created_command_id bytea NOT NULL CHECK(octet_length(created_command_id)=16),
 PRIMARY KEY(tenant_id,factor_id),UNIQUE(tenant_id,created_purpose,created_command_id),
 FOREIGN KEY(tenant_id,created_purpose,created_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id));
INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 VALUES($1,$2,'suspended',2,2,2,'anonymization-pending');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($3,$1,'identity.mfa.enable',$4,1,$5),($6,$1,'identity.user.anonymize',$4,1,$5);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($3,$1,'identity.mfa.enable','committed',3,3,$3,now(),now(),now(),now(),1,'committed',$7,now(),$8,4,2,2,decode(repeat('5a',64),'hex'),$8),
 ($6,$1,'identity.user.anonymize','committed',1,1,$6,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),NULL,NULL,NULL,NULL,NULL,NULL);
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,identifier_id,label,created_purpose,created_command_id)
 VALUES($1,$2,$9,1,'retained-recipient','retained-label','identity.mfa.enable',$3);
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES($1,$10,1,$2,$6,'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),
 1,2,1,2,1,2,false,1,7,$11,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT $1,$10,1,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM jsonb_array_elements($12::text::jsonb) WITH ORDINALITY AS m(entry,ordinality)`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID), key, fingerprint[:], q.safeFields, anonymizeKey, result, encoded,
		spec.Binding.RecordID, string(scope.CascadeID), lifecycleEventID(anonymize, 0), manifest); err != nil {
		t.Fatal("populate exact native OTP origin and pending cascade", err)
	}
	if _, err := pool.Raw().Exec(ctx, requestKeySQL+requestKeyPreparationSQL); err != nil {
		t.Fatal("install original request input history", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES('otp-output',decode(repeat('01',32),'hex'));
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES('otp-output',$1,'input-actor','user','POST','identity.mfa.enable',decode(repeat('04',32),'hex'),$2,$3,1,$4,
 decode(repeat('05',32),'hex'),decode(repeat('06',64),'hex'))`, pgx.QueryExecModeSimpleProtocol,
		string(scope.TenantID), key, fingerprint[:], q.safeFields); err != nil {
		t.Fatal("populate retained original input independently of generated output", err)
	}
	return ctx, pool, scope, command, plan
}

func TestUserAnonymizeOTPEnrollmentOutputExactTransition(t *testing.T) {
	ctx, pool, scope, command, _ := otpEnrollmentOutputDatabase(t)
	spec, _ := command.Feature()
	history, err := (UserAnonymizeOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	admission, err := LockUserAnonymizeConsumerAdmission(ctx, tx, scope, UserAnonymizeConsumerSelection{
		ID: anonymizeFactorOwner, Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7,
	})
	if err != nil || admission.Held {
		t.Fatal("exact OTP cascade admission", err)
	}
	got, err := StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, tx, scope, spec.Binding.CommandID, UserAnonymizeOTPEnrollmentOutputSelection{
		Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7,
	})
	if err != nil || got.Status != UserAnonymizeOTPEnrollmentOutputStaged {
		t.Fatal("exact admitted OTP output transition", got, err)
	}
}
func TestUserAnonymizeOTPEnrollmentOutputNativeCustody(t *testing.T) {
	ctx, pool, scope, command, _ := otpEnrollmentOutputDatabase(t)
	spec, _ := command.Feature()
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	selection := UserAnonymizeOTPEnrollmentOutputSelection{Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7}
	read := func(reader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) (string, bool) {
		t.Helper()
		var snapshot string
		var output bool
		if err := reader.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
 'otp_enrollment_output_erased_cascade_id','otp_enrollment_output_erased_generation'] ORDER BY command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity.request_key_mappings r),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.otp_factors f),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id) FROM identity.user_anonymize_cascades a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY ordinal) FROM identity.user_anonymize_consumers m))::text,
 (SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1)`, key).Scan(&snapshot, &output); err != nil {
			t.Fatal("observe original command, claim, input, factor and cascade custody", err)
		}
		return snapshot, output
	}
	before, output := read(pool.Raw())
	if !output {
		t.Fatal("fixture did not retain generated output")
	}
	history, err := (UserAnonymizeOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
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
			t.Fatal("append populated OTP output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='identity.commands'::regclass
 AND conname='identity_otp_enrollment_output_disposition_shape'`).Scan(&validated); err != nil || validated != (i == 1) {
			t.Fatal("expansion and validation did not commit separately", validated, err)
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
	stage := func(t *testing.T, tx pgx.Tx, want UserAnonymizeOTPEnrollmentOutputStatus) {
		t.Helper()
		got, err := StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err != nil || got.Status != want {
			t.Fatal("exact admitted OTP output disposition", got.Status, err)
		}
	}
	t.Run("dormant marker does not weaken live preparation custody", func(t *testing.T) {
		for _, mutation := range []string{
			`preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL`,
			`otp_enrollment_output_erased_cascade_id='000000000000000000001A',otp_enrollment_output_erased_generation=1`,
			`otp_enrollment_output_erased_cascade_id='000000000000000000001A'`,
			`preparation_started_generation=3`,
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
	t.Run("hold precedes protected inspection", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3;
 ALTER TABLE identity_mfa.otp_factors RENAME TO inaccessible_otp_factors`); err != nil {
			t.Fatal(err)
		}
		stage(t, tx, UserAnonymizeOTPEnrollmentOutputHeld)
	})
	t.Run("exact admission and contract required", func(t *testing.T) {
		for _, mutate := range []func(*UserAnonymizeCascadeScope, *UserAnonymizeOTPEnrollmentOutputSelection){
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeOTPEnrollmentOutputSelection) {
				s.UserID = "other-user"
			},
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeOTPEnrollmentOutputSelection) {
				s.TenantID = "other-tenant"
			},
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeOTPEnrollmentOutputSelection) { s.Generation++ },
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeOTPEnrollmentOutputSelection) {
				s.Contract.Version++
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeOTPEnrollmentOutputSelection) {
				s.RetentionPolicyVersion++
			},
		} {
			tx := begin(t)
			foreignScope, foreignSelection := scope, selection
			mutate(&foreignScope, &foreignSelection)
			if got, err := StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, tx, foreignScope, spec.Binding.CommandID, foreignSelection); err == nil || got != (UserAnonymizeOTPEnrollmentOutputResult{}) {
				t.Fatal("foreign admission changed generated output", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("wrong purpose and missing original are absent", func(t *testing.T) {
		tx := begin(t)
		missing, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []identity.CommandID{missing} {
			got, err := StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, tx, scope, id, selection)
			if err != nil || got.Status != UserAnonymizeOTPEnrollmentOutputAbsent {
				t.Fatal("missing native origin became disposal", got, err)
			}
		}
	})
	t.Run("TOTP and wrong native subject cannot substitute", func(t *testing.T) {
		for _, sql := range []string{
			`DELETE FROM identity_mfa.otp_factors`,
			`UPDATE identity_mfa.otp_factors SET user_id='other-user'`,
		} {
			tx := begin(t)
			if _, err := tx.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
			stage(t, tx, UserAnonymizeOTPEnrollmentOutputAbsent)
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("mismatched factor binding is conflict", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity_mfa.otp_factors SET factor_id='other-factor'`); err != nil {
			t.Fatal(err)
		}
		if got, err := StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection); err == nil || got != (UserAnonymizeOTPEnrollmentOutputResult{}) {
			t.Fatal("an unrelated factor substituted original attribution", err)
		}
	})
	t.Run("confirmed factor retains original attribution", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity_mfa.otp_factors SET state=2`); err != nil {
			t.Fatal(err)
		}
		confirmed, _ := read(tx)
		stage(t, tx, UserAnonymizeOTPEnrollmentOutputStaged)
		if snapshot, output := read(tx); snapshot != confirmed || output {
			t.Fatal("output disposal changed confirmed native factor custody")
		}
	})
	t.Run("historical revoked recipient-erased factor retains original attribution", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity_mfa.otp_factors SET state=3,identifier_id=NULL,label=''`); err != nil {
			t.Fatal(err)
		}
		revoked, _ := read(tx)
		stage(t, tx, UserAnonymizeOTPEnrollmentOutputStaged)
		if snapshot, output := read(tx); snapshot != revoked || output {
			t.Fatal("output disposal depended on current factor state or changed authoritative history")
		}
	})
	t.Run("rollback and identical re-entry", func(t *testing.T) {
		tx := begin(t)
		stage(t, tx, UserAnonymizeOTPEnrollmentOutputStaged)
		stage(t, tx, UserAnonymizeOTPEnrollmentOutputStaged)
		if snapshot, output := read(tx); snapshot != before || output {
			t.Fatal("disposition changed retained original custody")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if snapshot, output := read(pool.Raw()); snapshot != before || !output {
			t.Fatal("rollback lost original output or altered history")
		}
	})
	t.Run("duplicate and hold writers serialize", func(t *testing.T) {
		tx := begin(t)
		stage(t, tx, UserAnonymizeOTPEnrollmentOutputStaged)
		for _, action := range []string{"duplicate", "hold"} {
			other := begin(t)
			if _, err := other.Exec(ctx, `SET LOCAL lock_timeout='50ms'`); err != nil {
				t.Fatal(err)
			}
			var err error
			if action == "duplicate" {
				_, err = StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, other, scope, spec.Binding.CommandID, selection)
			} else {
				_, err = other.Exec(ctx, `UPDATE identity.users SET legal_hold=true WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID))
			}
			if err == nil {
				t.Fatal("concurrent worker or hold escaped admitted user lock")
			}
			if err := other.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("committed output is irreversible and original replay survives", func(t *testing.T) {
		for range 2 {
			tx := begin(t)
			stage(t, tx, UserAnonymizeOTPEnrollmentOutputStaged)
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if snapshot, output := read(pool.Raw()); snapshot != before || output {
				t.Fatal("commit or exact retry changed retained original history")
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
			t.Fatal("original terminal replay regenerated or lost its receipt", err)
		}
		if err := retainJournalPreparation(ctx, tx, q, journalReservation{disposition: journalOwned, generation: 3}, [16]byte{4}, []byte("not-output")); err == nil {
			t.Fatal("terminal retain resurrected generated output")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		for _, mutation := range []string{
			`preparation_ciphertext=decode('01','hex'),preparation_ciphertext_generation=2`,
			`otp_enrollment_output_erased_cascade_id=NULL,otp_enrollment_output_erased_generation=NULL`,
			`otp_enrollment_output_erased_generation=2`,
			`preparation_started_generation=3`,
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
