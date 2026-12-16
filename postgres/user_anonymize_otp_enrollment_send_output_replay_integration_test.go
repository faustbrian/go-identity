//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// Persisted kernel custody only: no authenticated session, OTP generation or
// delivery. The genuine Reference witness separately owns producer composition.
func otpEnrollmentSendReplayObservation(t *testing.T, scope UserAnonymizeCascadeScope) (identity.CommandID, string, commandObservation) {
	t.Helper()
	spec := featureCodecSpec()
	spec.Operation = otpEnrollmentSendOutputOperation()
	spec.Binding.TenantID, spec.Binding.UserID = scope.TenantID, scope.UserID
	spec.Binding.ActorID = identity.ActorID(scope.UserID)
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
	spec.Binding.RecordID, spec.Binding.CorrelationID = string(factor), string(spec.Binding.CommandID)
	claim, err := prepareClaim(featureCodecCommand(t, spec), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	_, _, plan := featurePlanFixture(t)
	plan.Feature = &FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
	plan.Contributors[3] = plan.Feature.Contributor
	plan.Contributors = append(plan.Contributors, (&commandCounterProbe{}).Descriptor())
	plan.SubjectType = "factor"
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{3}}
	plan.Lifecycle = &LifecyclePlan{EventType: "otp.sent.v1", BeforeVersion: 2, AfterVersion: 3}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = spec.Operation.OperationID, "protected"
	declaration, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.Delivery = deliveryTestPlan()
	plan.Contributors = append(plan.Contributors, plan.Delivery.Contributor)
	final, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	result, err := encodeJournalResult(claim, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted,
		AuditEventID: "enrollment-send-output-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 2, AfterVersion: 3}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1, 0).UTC()
	observed := commandObservation{tenant: string(scope.TenantID), purpose: spec.Operation.OperationID,
		scope: claim.safeFields, fingerprint: fingerprint[:], fingerprintKeyVersion: 1,
		state: new("committed"), class: new("committed"), preparationProfile: new(int16(4)),
		plan: final, declaration: declaration, resultVersion: new(int32(1)), result: result, until: new(now), now: now}
	if _, _, err := validateOTPEnrollmentSendOutputOrigin(scope, spec.Binding.CommandID, observed); err != nil {
		t.Fatal("fixture lost its original enrollment-send declaration", err)
	}
	return spec.Binding.CommandID, string(factor), observed
}

func TestUserAnonymizeOTPEnrollmentSendOutputTerminalReplayWithTrustedPredecessor(t *testing.T) {
	ctx, pool, scope, proofKey := totpStepUpOutputMigrationDatabase(t)
	send, factor, sendObserved := otpEnrollmentSendReplayObservation(t, scope)
	_, revoke, revokeObserved := trustedDeviceRevokeOutputObservation(t, scope.TenantID, scope.UserID)
	persist := func(original identity.CommandID, observed commandObservation) []byte {
		t.Helper()
		key, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,$5);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,$3,'committed',3,3,$1,now(),now(),now(),now(),1,'committed',$6,now(),$7,4,2,2,decode(repeat('5d',64),'hex'),$8);`,
			pgx.QueryExecModeSimpleProtocol, key, observed.tenant, observed.purpose, observed.fingerprint, observed.scope,
			observed.result, observed.plan, observed.declaration); err != nil {
			t.Fatal("persist exact original terminal custody", err)
		}
		return key
	}
	sendKey, revokeKey := persist(send, sendObserved), persist(revoke, revokeObserved)
	// Reuse the trusted kernel fixture's attribution projection, with its native
	// consumed-purpose constraint retained rather than removing that boundary.
	// OTP row_version/enable origin are the columns consumed by this kernel path.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.factor_verifications DROP CONSTRAINT factor_verifications_used_purpose_check;
ALTER TABLE identity_mfa.factor_verifications ADD CONSTRAINT factor_verifications_used_purpose_check
 CHECK(used_purpose IN('identity.mfa.recovery-regenerate','identity.mfa.factor-update','identity.mfa.disable','identity.email.change-request','identity.mfa.trusted-device-revoke'));
CREATE INDEX mfa_trusted_device_revoke_proof_origin ON identity_mfa.factor_verifications(tenant_id,user_id,used_command_id,used_purpose,proof_id)
 WHERE used_purpose='identity.mfa.trusted-device-revoke' AND used_command_id IS NOT NULL;
UPDATE identity_mfa.factor_verifications SET used_command_id=$1,used_purpose='identity.mfa.trusted-device-revoke',used_at=now() WHERE command_id=$2;
CREATE TABLE identity_mfa.trusted_devices(tenant_id identity.directory_id,user_id identity.directory_id,device_id text COLLATE "C",state text,
 revoked_command_id bytea,revoked_purpose text,revocation_authority_version identity.version,
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,revoked_purpose,revoked_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id));
CREATE INDEX mfa_trusted_device_revoked_command_scope ON identity_mfa.trusted_devices(tenant_id,user_id,revoked_command_id,device_id)
 WHERE state='revoked' AND revoked_command_id IS NOT NULL;
INSERT INTO identity_mfa.trusted_devices VALUES($3,$4,'retained-device','revoked',$1,'identity.mfa.trusted-device-revoke',1);
CREATE TABLE identity_mfa.otp_factors(tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,
 factor_id text COLLATE "C" NOT NULL,row_version identity.version NOT NULL,created_purpose text COLLATE "C" NOT NULL,
 PRIMARY KEY(tenant_id,factor_id),FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id));
INSERT INTO identity_mfa.otp_factors VALUES($3,$4,$5,3,'identity.mfa.enable');
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES('totp-output',$3,$4,'user','POST','identity.mfa.otp-send',decode(repeat('17',32),'hex'),$6,$7,1,$8,
 decode(repeat('15',32),'hex'),decode(repeat('16',64),'hex'));`, pgx.QueryExecModeSimpleProtocol,
		revokeKey, proofKey, string(scope.TenantID), string(scope.UserID), factor, sendKey, sendObserved.fingerprint, sendObserved.scope); err != nil {
		t.Fatal("populate original mapped enrollment-send and trusted lineage", err)
	}
	type snapshot struct {
		retained      string
		outputs       int
		activeMarkers int
	}
	observe := func(reader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) snapshot {
		t.Helper()
		var got snapshot
		if err := reader.QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['otp_enrollment_send_output_erased_cascade_id','otp_enrollment_send_output_erased_generation',
 'trusted_device_revoke_output_erased_cascade_id','trusted_device_revoke_output_erased_generation',
 'otp_active_output_erased_cascade_id','otp_active_output_erased_generation']
 -CASE WHEN command_id IN($1,$2) THEN ARRAY['preparation_ciphertext','preparation_ciphertext_generation'] ELSE ARRAY[]::text[] END ORDER BY command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity.request_key_mappings r),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.otp_factors f),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.totp_factors f),
 (SELECT jsonb_agg(to_jsonb(v) ORDER BY proof_id) FROM identity_mfa.factor_verifications v),
 (SELECT jsonb_agg(to_jsonb(d) ORDER BY device_id) FROM identity_mfa.trusted_devices d),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id) FROM identity.user_anonymize_cascades a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY ordinal) FROM identity.user_anonymize_consumers m))::text,'UTF8')),'hex'),
 (SELECT count(*) FROM identity.commands WHERE command_id IN($1,$2) AND preparation_ciphertext IS NOT NULL AND preparation_ciphertext_generation IS NOT NULL),
 (SELECT count(*) FROM identity.commands c WHERE to_jsonb(c)->>'otp_active_output_erased_cascade_id' IS NOT NULL
  OR to_jsonb(c)->>'otp_active_output_erased_generation' IS NOT NULL)`,
			sendKey, revokeKey).Scan(&got.retained, &got.outputs, &got.activeMarkers); err != nil || len(got.retained) != 64 {
			t.Fatal("observe original receipt, declaration, input, lineage and pending admission custody", err)
		}
		return got
	}
	before := observe(pool.Raw())
	if before.outputs != 2 || before.activeMarkers != 0 {
		t.Fatal("fixture did not retain both original generated outputs")
	}
	for _, selected := range []struct {
		source     migrations.Source
		constraint string
	}{
		{UserAnonymizeTrustedDeviceRevokeOutputMigrationSource{Version: 24, ValidationVersion: 25}, "identity_trusted_device_revoke_output_disposition_shape"},
		{UserAnonymizeOTPActiveOutputMigrationSource{Version: 26, ValidationVersion: 27}, "identity_otp_active_output_disposition_shape"},
		{UserAnonymizeOTPEnrollmentSendOutputMigrationSource{Version: 28, ValidationVersion: 29}, "identity_otp_enrollment_send_output_disposition_shape"},
	} {
		history, err := selected.source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i, step := range history {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				_ = rollbackPreparation(tx)
				t.Fatal("install composed output history", step.Name(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var validated bool
			if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='identity.commands'::regclass AND conname=$1`, selected.constraint).Scan(&validated); err != nil || validated != (i == 1) || observe(pool.Raw()) != before {
				t.Fatal("composed expansion/validation changed original custody or validation order", step.Name(), err)
			}
		}
	}
	replay := func(original identity.CommandID, observed commandObservation) {
		t.Helper()
		_, operation, err := decodeObservedScope(observed.scope)
		if err != nil {
			t.Fatal(err)
		}
		claim := claimRequest{commandID: original, tenant: scope.TenantID, purpose: observed.purpose, feature: operation, safeFields: observed.scope}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		got, err := reservePreparationJournal(ctx, tx, claim, claimReplay, [16]byte{1}, time.Second, 4)
		if err != nil || got.journal.disposition != journalTerminal || got.journal.result == nil || got.generate || got.output != nil || got.outputGeneration != 0 || got.journal.generation != 3 || got.journal.attempt != 3 {
			t.Fatal("disposed output lost terminal reservation or allowed generation", err)
		}
		encoded, err := encodeJournalResult(claim, *got.journal.result)
		defer clear(encoded)
		if err != nil || !bytes.Equal(encoded, observed.result) {
			t.Fatal("terminal reservation changed its exact original receipt", err)
		}
	}
	contract := testUserAnonymizeContracts()[anonymizeFactorOwner]
	for i, selected := range []struct {
		name     string
		original identity.CommandID
		observed commandObservation
	}{
		{"trusted predecessor", revoke, revokeObserved},
		{"enrollment send", send, sendObserved},
	} {
		t.Run(selected.name, func(t *testing.T) {
			for _, commit := range []bool{false, true, true} {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = rollbackPreparation(tx) })
				if selected.original == revoke {
					got, err := StageUserAnonymizeTrustedDeviceRevokeOutputErasure(ctx, tx, scope, revoke,
						UserAnonymizeTrustedDeviceRevokeOutputSelection{Contract: contract, RetentionPolicyVersion: 7})
					if err != nil || got.Status != UserAnonymizeTrustedDeviceRevokeOutputStaged {
						t.Fatal("enrollment-send migration lost trusted output exception", err)
					}
				} else {
					got, err := StageUserAnonymizeOTPEnrollmentSendOutputErasure(ctx, tx, scope, send,
						UserAnonymizeOTPEnrollmentSendOutputSelection{Contract: contract, RetentionPolicyVersion: 7})
					if err != nil || got.Status != UserAnonymizeOTPEnrollmentSendOutputStaged {
						t.Fatal("dispose exact admitted original enrollment-send output", err)
					}
				}
				want := snapshot{retained: before.retained, outputs: 1 - i}
				if observe(tx) != want {
					t.Fatal("disposition changed more than selected generated output")
				}
				if commit {
					err = tx.Commit(ctx)
				} else {
					err = tx.Rollback(ctx)
					want.outputs++
				}
				if err != nil || observe(pool.Raw()) != want {
					t.Fatal("rollback, commit or identical retry changed original custody", err)
				}
				if commit {
					replay(selected.original, selected.observed)
				}
			}
		})
	}
	replay(revoke, revokeObserved)
}
