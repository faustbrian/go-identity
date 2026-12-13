//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// The native verification origin and command shape are synthetic custody, not
// an authenticated primary session, usable TOTP code or signed factor proof.
func totpStepUpOutputMigrationDatabase(t *testing.T) (context.Context, *database.Pool, UserAnonymizeCascadeScope, []byte) {
	t.Helper()
	ctx, pool, scope, _ := totpURIOutputMigrationDatabase(t)
	var factor string
	if err := pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2`,
		string(scope.TenantID), string(scope.UserID)).Scan(&factor); err != nil {
		t.Fatal(err)
	}
	spec := featureCodecSpec()
	spec.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: totpStepUpOutputPurpose, SchemaID: "mfa-totp-step-up", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	spec.Binding.TenantID, spec.Binding.UserID = scope.TenantID, scope.UserID
	spec.Binding.ActorID, spec.Binding.RecordID = identity.ActorID(scope.UserID), factor
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	var err error
	spec.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Binding.CorrelationID = string(spec.Binding.CommandID)
	spec.Fields = []identity.FeatureField{{Name: "factor.before", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 2}}}
	command := featureCodecCommand(t, spec)
	_, _, plan := featurePlanFixture(t)
	plan.Feature = &FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
	plan.Contributors[3] = plan.Feature.Contributor
	plan.Contributors = append(plan.Contributors, (&commandCounterProbe{}).Descriptor())
	plan.SubjectType = "factor"
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{3}}
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.verified.v1", BeforeVersion: 2, AfterVersion: 3}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = spec.Operation.OperationID, "protected"
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, q.canonical)
	encoded, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal("encode original step-up preparation", err)
	}
	if _, err := decodeFeaturePlan(spec.Binding, fingerprint, encoded); err != nil {
		t.Fatal("decode original step-up preparation", err)
	}
	result, err := encodeJournalResult(q, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "stepup-output-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 2, AfterVersion: 3}})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	// This is the native FactorVerificationMigrationSource issuance/use shape;
	// its module is a descendant and cannot be imported by the kernel tests.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.totp_factors ADD UNIQUE(tenant_id,user_id,factor_id);
CREATE TABLE identity_mfa.factor_verifications (
 proof_id text COLLATE "C" PRIMARY KEY CHECK(proof_id ~ '^[A-Za-z0-9_-]{22}$'),
 tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,
 factor_id text COLLATE "C" NOT NULL,enrollment_version identity.version NOT NULL,factor_authority_version identity.version NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose='identity.mfa.totp-verify'),
 record bytea NOT NULL CHECK(octet_length(record) BETWEEN 1 AND 32768),
 used_command_id bytea CHECK(octet_length(used_command_id)=16),
 used_purpose text COLLATE "C" CHECK(used_purpose='identity.mfa.recovery-regenerate'),
 used_at timestamptz CHECK(isfinite(used_at)),
 UNIQUE(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,user_id,factor_id) REFERENCES identity_mfa.totp_factors(tenant_id,user_id,factor_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,used_purpose,used_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(proof_id=translate(rtrim(encode(command_id,'base64'),'='),'+/','-_')),
 CHECK(num_nonnulls(used_command_id,used_purpose,used_at) IN(0,3)));
CREATE INDEX mfa_factor_verification_subject ON identity_mfa.factor_verifications(tenant_id,user_id,proof_id);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.totp-verify',$3,1,$4);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.mfa.totp-verify','committed',3,3,$1,now(),now(),now(),now(),1,'committed',$5,now(),$6,4,2,2,decode(repeat('5d',64),'hex'),$6);
INSERT INTO identity_mfa.factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
 VALUES($7,$2,$8,$9,1,1,$1,'identity.mfa.totp-verify',decode(repeat('1a',64),'hex'));`, pgx.QueryExecModeSimpleProtocol,
		key, string(scope.TenantID), fingerprint[:], q.safeFields, result, encoded,
		string(spec.Binding.CommandID), string(scope.UserID), factor); err != nil {
		t.Fatal("populate original native step-up custody", err)
	}
	return ctx, pool, scope, key
}

func TestUserAnonymizeTOTPStepUpOutputMigrationPreservesNativeCustody(t *testing.T) {
	for _, predecessor := range []string{"counter-preparation", "selected-uri-output"} {
		t.Run(predecessor, func(t *testing.T) {
			ctx, pool, scope, key := totpStepUpOutputMigrationDatabase(t)
			if predecessor == "selected-uri-output" {
				installTOTPURIOutputMigration(t, ctx, pool)
			}
			read := func() (string, string, string, bool) {
				t.Helper()
				var retained, relations, guard string
				var output bool
				if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['totp_stepup_output_erased_cascade_id','totp_stepup_output_erased_generation']
 -CASE WHEN command_id=$1 THEN ARRAY['preparation_ciphertext','preparation_ciphertext_generation'] ELSE ARRAY[]::text[] END ORDER BY command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity.request_key_mappings r),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.totp_factors f),
 (SELECT jsonb_agg(to_jsonb(v) ORDER BY proof_id) FROM identity_mfa.factor_verifications v),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id) FROM identity.user_anonymize_cascades a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY ordinal) FROM identity.user_anonymize_consumers m))::text,
 (SELECT jsonb_object_agg(c.relname,pg_relation_filenode(c.oid))::text FROM pg_class c
 WHERE c.oid='identity.commands'::regclass OR c.oid IN (SELECT indexrelid FROM pg_index WHERE indrelid='identity.commands'::regclass)),
 pg_get_functiondef('identity.guard_command_preparation()'::regprocedure),
 (SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1)`, key).Scan(&retained, &relations, &guard, &output); err != nil {
					t.Fatal("read retained native step-up custody", err)
				}
				return retained, relations, guard, output
			}
			before, relations, guard, output := read()
			if !output {
				t.Fatal("fixture did not retain original preparation")
			}
			history, err := (UserAnonymizeTOTPStepUpOutputMigrationSource{Version: 24, ValidationVersion: 25}).Load(ctx)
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
					t.Fatal("install step-up disposition history", step.Name(), err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				after, currentRelations, currentGuard, output := read()
				if after != before || currentRelations != relations || currentGuard != guard || !output {
					t.Fatal("migration changed native data, populated relations or original preparation guard", i)
				}
				var validated bool
				if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint
 WHERE conrelid='identity.commands'::regclass AND conname='identity_totp_stepup_output_disposition_shape'`).Scan(&validated); err != nil || validated != (i == 1) {
					t.Fatal("step-up expansion and validation were not separate", err)
				}
			}
			const erase = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_stepup_output_erased_cascade_id=$2,totp_stepup_output_erased_generation=1 WHERE command_id=$1`
			for range 2 {
				if tag, err := pool.Raw().Exec(ctx, erase, key, string(scope.CascadeID)); err != nil || tag.RowsAffected() != 1 {
					t.Fatal("exact native step-up disposition or marker replay failed", err)
				}
			}
			after, _, currentGuard, output := read()
			if after != before || currentGuard != guard || output {
				t.Fatal("step-up disposition changed signed verification, factor, receipt, plan, input or unrelated custody")
			}
			if predecessor == "selected-uri-output" {
				if tag, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_uri_output_erased_cascade_id=$1,totp_uri_output_erased_generation=1 WHERE purpose='identity.mfa.totp-uri'`, string(scope.CascadeID)); err != nil || tag.RowsAffected() != 1 {
					t.Fatal("step-up migration changed the selected native URI exception", err)
				}
			}
		})
	}
}
