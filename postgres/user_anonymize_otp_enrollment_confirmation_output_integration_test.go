//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"github.com/faustbrian/go-authorization/v3"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// This fixture proves the kernel's native row attribution and journal custody,
// not encryption, primary proof or the production MFA enrollment service.
func otpEnrollmentConfirmationOutputDatabase(t *testing.T) (context.Context, *database.Pool, UserAnonymizeCascadeScope, identity.Command, CommandPlan) {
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
	spec.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-verify", SchemaID: "mfa-otp-enrollment-confirm", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	spec.Binding.TenantID, spec.Binding.UserID = scope.TenantID, scope.UserID
	spec.Binding.ActorKind, spec.Binding.ActorID = authorization.SubjectUser, identity.ActorID(scope.UserID)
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
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.enrolled.v1", BeforeVersion: 3, AfterVersion: 4}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = "identity.mfa.otp-verify", "protected"
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, q.canonical)
	declaration, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	_, otp := otpPlanFixture(t)
	plan.OTP = otp.OTP
	plan.Contributors = append(plan.Contributors, otpDescriptor())
	encoded, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal("encode original native enrollment plan", err)
	}
	if _, err := decodeFeaturePlan(spec.Binding, fingerprint, encoded); err != nil {
		t.Fatal("decode original native enrollment plan", err)
	}
	result, err := encodeJournalResult(q, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "otp-output-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 3, AfterVersion: 4}})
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
	enrollmentKey, _ := base64.RawURLEncoding.DecodeString(string(factor))
	// The bounded origin key is the real native UNIQUE tuple from
	// mfa/postgres/otp_factor_migrations.go. Opaque bytes cannot enroll/authenticate.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA identity_mfa;
CREATE TABLE identity_mfa.otp_factors (
 tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,
 factor_id text COLLATE "C" NOT NULL,state smallint NOT NULL,
 identifier_id text,label text NOT NULL DEFAULT '',created_purpose text COLLATE "C" NOT NULL,
 created_command_id bytea NOT NULL CHECK(octet_length(created_command_id)=16),
 activation_command_id bytea,activation_purpose text NOT NULL,activation_before_version identity.version,activation_authority_before identity.version,confirmed_at timestamptz,
 PRIMARY KEY(tenant_id,factor_id),UNIQUE(tenant_id,created_purpose,created_command_id),
 FOREIGN KEY(tenant_id,created_purpose,created_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id));
CREATE UNIQUE INDEX mfa_otp_activation_command_unique ON identity_mfa.otp_factors(tenant_id,activation_command_id) WHERE activation_command_id IS NOT NULL;
INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 VALUES($1,$2,'suspended',2,2,2,'anonymization-pending');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($3,$1,'identity.mfa.otp-verify',$4,1,$5),($6,$1,'identity.user.anonymize',$4,1,$5),($13,$1,'identity.mfa.enable',$4,1,$5);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($3,$1,'identity.mfa.otp-verify','committed',3,3,$3,now(),now(),now(),now(),1,'committed',$7,now(),$8,4,2,2,decode(repeat('5a',64),'hex'),$14),
 ($13,$1,'identity.mfa.enable','committed',1,1,$13,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),NULL,NULL,NULL,NULL,NULL,NULL),
 ($6,$1,'identity.user.anonymize','committed',1,1,$6,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),NULL,NULL,NULL,NULL,NULL,NULL);
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,identifier_id,label,created_purpose,created_command_id,activation_command_id,activation_purpose,activation_before_version,activation_authority_before,confirmed_at)
 VALUES($1,$2,$9,2,'retained-recipient','retained-label','identity.mfa.enable',$13,$3,'identity.mfa.otp-verify',3,2,now());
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
		spec.Binding.RecordID, string(scope.CascadeID), lifecycleEventID(anonymize, 0), manifest, enrollmentKey, declaration); err != nil {
		t.Fatal("populate exact native OTP origin and pending cascade", err)
	}
	if _, err := pool.Raw().Exec(ctx, requestKeySQL+requestKeyPreparationSQL); err != nil {
		t.Fatal("install original request input history", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES('otp-output',decode(repeat('01',32),'hex'));
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES('otp-output',$1,'input-actor','user','POST','identity.mfa.otp-verify',decode(repeat('04',32),'hex'),$2,$3,1,$4,
 decode(repeat('05',32),'hex'),decode(repeat('06',64),'hex'))`, pgx.QueryExecModeSimpleProtocol,
		string(scope.TenantID), key, fingerprint[:], q.safeFields); err != nil {
		t.Fatal("populate retained original input independently of generated output", err)
	}
	return ctx, pool, scope, command, plan
}

func TestUserAnonymizeOTPEnrollmentConfirmationOutputRollbackAndCustody(t *testing.T) {
	ctx, pool, scope, command, _ := otpEnrollmentConfirmationOutputDatabase(t)
	spec, _ := command.Feature()
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	history, err := (UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func(reader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) (string, bool) {
		t.Helper()
		var retained string
		var output bool
		err := reader.QueryRow(ctx, `SELECT jsonb_build_array(
  (SELECT jsonb_agg(to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','otp_enrollment_confirmation_output_erased_cascade_id','otp_enrollment_confirmation_output_erased_generation'] ORDER BY command_id) FROM identity.commands c),
  (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity.request_key_mappings r),
  (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.otp_factors f))::text,
  (SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1)`, key).Scan(&retained, &output)
		if err != nil {
			t.Fatal(err)
		}
		return retained, output
	}
	before, exists := snapshot(pool.Raw())
	if !exists {
		t.Fatal("missing initial custody")
	}
	selection := UserAnonymizeOTPEnrollmentConfirmationOutputSelection{Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7}
	stage := func(tx pgx.Tx) {
		t.Helper()
		got, err := StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err != nil || got.Status != UserAnonymizeOTPEnrollmentConfirmationOutputStaged {
			t.Fatal("exact duplicate disposition", err)
		}
	}
	for _, commit := range []bool{false, true} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		stage(tx)
		stage(tx)
		if after, output := snapshot(tx); after != before || output {
			t.Fatal("disposal changed original receipt, input, claims or native custody")
		}
		if commit {
			err = tx.Commit(ctx)
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
		if after, output := snapshot(pool.Raw()); after != before || output == commit {
			t.Fatal("rollback or commit lost custody boundary")
		}
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	stage(tx)
}

func TestUserAnonymizeOTPEnrollmentConfirmationOutputRequiresExactNativeActivation(t *testing.T) {
	ctx, pool, scope, command, _ := otpEnrollmentConfirmationOutputDatabase(t)
	spec, _ := command.Feature()
	history, err := (UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	selection := UserAnonymizeOTPEnrollmentConfirmationOutputSelection{Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7}
	for _, mutation := range []string{
		`DELETE FROM identity_mfa.otp_factors`,
		`UPDATE identity_mfa.otp_factors SET user_id='other-user'`,
		`UPDATE identity_mfa.otp_factors SET activation_command_id=created_command_id`,
		`UPDATE identity_mfa.otp_factors SET activation_before_version=4`,
		`UPDATE identity_mfa.otp_factors SET activation_before_version=NULL`,
		`UPDATE identity_mfa.otp_factors SET activation_authority_before=NULL`,
		`UPDATE identity_mfa.otp_factors SET confirmed_at=NULL`,
		`UPDATE identity_mfa.otp_factors SET factor_id='other-factor'`,
	} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, mutation); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		got, err := StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err == nil || got != (UserAnonymizeOTPEnrollmentConfirmationOutputResult{}) {
			t.Fatal("missing historical activation became disposal")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("revoked native row retains initial activation ownership", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		if _, err := tx.Exec(ctx, `UPDATE identity_mfa.otp_factors SET state=3,identifier_id=NULL,label=''`); err != nil {
			t.Fatal(err)
		}
		got, err := StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err != nil || got.Status != UserAnonymizeOTPEnrollmentConfirmationOutputStaged {
			t.Fatal("current state replaced immutable activation ownership", err)
		}
	})
	t.Run("hold precedes optional schema inspection", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3;
ALTER TABLE identity_mfa.otp_factors RENAME TO inaccessible_confirmation_factors`); err != nil {
			t.Fatal(err)
		}
		got, err := StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err != nil || got.Status != UserAnonymizeOTPEnrollmentConfirmationOutputHeld {
			t.Fatal("hold did not precede protected custody inspection", err)
		}
	})
}
