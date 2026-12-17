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
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Persisted kernel custody, not an authenticated session or usable OTP/proof.
// MFA/Postgres imports this package; the separate genuine Reference witness
// owns producer composition without introducing a kernel-to-MFA import cycle.
func otpActiveReplayObservation(t *testing.T, scope UserAnonymizeCascadeScope, verify bool) (identity.CommandID, string, commandObservation) {
	t.Helper()
	_, original, factor, observed := totpStepUpOutputObservation(t, scope.TenantID, scope.UserID, otpActiveOutputOperation(verify))
	binding, _, err := decodeObservedScope(observed.scope)
	if err != nil {
		t.Fatal(err)
	}
	declaration, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	if err != nil {
		t.Fatal(err)
	}
	if !verify {
		declaration.Lifecycle.EventType = "otp.sent.v1"
	}
	observed.declaration, err = encodeFeaturePlan(binding, [32]byte(observed.fingerprint), declaration)
	if err != nil {
		t.Fatal(err)
	}
	final := declaration
	if verify {
		final.OTP = &OTPAttemptPlan{AttemptID: "BAQEBAQEBAQEBAQEBAQEBA", AttemptFingerprint: [32]byte{1}, FingerprintKeyVersion: 1,
			ChallengeID: "BQUFBQUFBQUFBQUFBQUFBQ", ScopeDigest: [32]byte{2}, DigestKeyVersion: 1, ExpectedVersion: 1, Mode: OTPConsume}
		final.Contributors = append(final.Contributors, otpDescriptor())
	} else {
		final.Delivery = deliveryTestPlan()
		final.Contributors = append(final.Contributors, final.Delivery.Contributor)
	}
	observed.plan, err = encodeFeaturePlan(binding, [32]byte(observed.fingerprint), final)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateOTPActiveOutputOrigin(scope, original, factor, observed); err != nil {
		t.Fatal("fixture lost its exact typed active origin", err)
	}
	original, observed = freshOTPActiveReplayObservation(t, observed)
	return original, factor, observed
}

// The observation fixtures use the same fixed command key in isolated unit
// tests. Give each persisted original its own consistently encoded key here.
func freshOTPActiveReplayObservation(t *testing.T, observed commandObservation) (identity.CommandID, commandObservation) {
	t.Helper()
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || operation == nil {
		t.Fatal("decode original typed scope", err)
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	if err != nil {
		t.Fatal(err)
	}
	declaration, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.declaration)
	if err != nil {
		t.Fatal(err)
	}
	oldClaim := claimRequest{commandID: binding.CommandID, tenant: binding.TenantID, purpose: binding.OperationID, feature: operation, safeFields: observed.scope}
	receipt, _, err := decodeJournalResultFailure(oldClaim, observed.result, "committed")
	if err != nil {
		t.Fatal(err)
	}
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.CorrelationID = string(binding.CommandID)
	claim, err := prepareClaim(featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: *operation}), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	observed.scope, observed.fingerprint = claim.safeFields, fingerprint[:]
	observed.plan, err = encodeFeaturePlan(binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	observed.declaration, err = encodeFeaturePlan(binding, fingerprint, declaration)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Binding = binding
	observed.result, err = encodeJournalResult(claim, receipt)
	if err != nil {
		t.Fatal(err)
	}
	return binding.CommandID, observed
}

func persistOTPActiveReplayObservation(t *testing.T, ctx context.Context, pool *database.Pool, original identity.CommandID, observed commandObservation) []byte {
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
		t.Fatal("persist original typed terminal custody", err)
	}
	return key
}

func assertOTPActiveTerminalReplay(t *testing.T, ctx context.Context, pool *database.Pool, original identity.CommandID, observed commandObservation) {
	t.Helper()
	_, operation, err := decodeObservedScope(observed.scope)
	if err != nil {
		t.Fatal(err)
	}
	claim := claimRequest{commandID: original, tenant: identity.TenantID(observed.tenant), purpose: observed.purpose, feature: operation, safeFields: observed.scope}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	replay, err := reservePreparationJournal(ctx, tx, claim, claimReplay, [16]byte{1}, time.Second, 4)
	if err != nil || replay.journal.disposition != journalTerminal || replay.journal.result == nil ||
		replay.generate || replay.output != nil || replay.outputGeneration != 0 || replay.journal.generation != 3 || replay.journal.attempt != 3 {
		t.Fatal("disposed output lost original terminal reservation or allowed generation", err)
	}
	encoded, err := encodeJournalResult(claim, *replay.journal.result)
	defer clear(encoded)
	if err != nil || !bytes.Equal(encoded, observed.result) {
		t.Fatal("terminal reservation changed its exact original receipt", err)
	}
}

func TestUserAnonymizeOTPActiveOutputReplayComposesWithTrustedRevoke(t *testing.T) {
	ctx, pool, scope, proofKey := totpStepUpOutputMigrationDatabase(t)
	send, factor, sendObserved := otpActiveReplayObservation(t, scope, false)
	verify, verifyFactor, verifyObserved := otpActiveReplayObservation(t, scope, true)
	if factor != verifyFactor {
		t.Fatal("selected send and verification must retain the same factor attribution")
	}
	_, revoke, revokeObserved := trustedDeviceRevokeOutputObservation(t, scope.TenantID, scope.UserID)
	revoke, revokeObserved = freshOTPActiveReplayObservation(t, revokeObserved)
	sendKey := persistOTPActiveReplayObservation(t, ctx, pool, send, sendObserved)
	verifyKey := persistOTPActiveReplayObservation(t, ctx, pool, verify, verifyObserved)
	revokeKey := persistOTPActiveReplayObservation(t, ctx, pool, revoke, revokeObserved)
	// Login completion has the same purpose but a different full operation and
	// anonymous scope. Its retained output is an unselected control, not step-up.
	_, login, loginObserved, _ := mfaOTPInputObservationFor(t, scope.TenantID, scope.UserID)
	persistOTPActiveReplayObservation(t, ctx, pool, login, loginObserved)

	// The consumed-purpose cutover and proof-origin index mirror the newer
	// mfa/postgres/trusted_device_revoke_factor_migration.go and
	// trusted_device_revoke_proof_origin_index.go. The remaining tables are the
	// existing kernel fixture's native attribution projections, not MFA engines.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.factor_verifications
 ADD CONSTRAINT factor_verifications_device_revoke_purpose_v1
 CHECK(used_purpose IN('identity.mfa.recovery-regenerate','identity.mfa.factor-update','identity.mfa.disable','identity.email.change-request','identity.mfa.trusted-device-revoke')) NOT VALID;
ALTER TABLE identity_mfa.factor_verifications VALIDATE CONSTRAINT factor_verifications_device_revoke_purpose_v1;
ALTER TABLE identity_mfa.factor_verifications DROP CONSTRAINT factor_verifications_used_purpose_check;
ALTER TABLE identity_mfa.factor_verifications RENAME CONSTRAINT factor_verifications_device_revoke_purpose_v1 TO factor_verifications_used_purpose_check;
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
CREATE TABLE identity_mfa.otp_factors(tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,factor_id text COLLATE "C" NOT NULL,
 PRIMARY KEY(tenant_id,factor_id),UNIQUE(tenant_id,user_id,factor_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id));
CREATE TABLE identity_mfa.otp_factor_verifications (
 proof_id text COLLATE "C" PRIMARY KEY CHECK(proof_id ~ '^[A-Za-z0-9_-]{22}$'),
 tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,factor_id text COLLATE "C" NOT NULL,
 enrollment_version identity.version NOT NULL,factor_authority_version identity.version NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),purpose text COLLATE "C" NOT NULL CHECK(purpose='identity.mfa.otp-verify'),
 record bytea NOT NULL CHECK(octet_length(record) BETWEEN 1 AND 32768),
 used_command_id bytea CHECK(octet_length(used_command_id)=16),used_purpose text COLLATE "C" CHECK(used_purpose='identity.mfa.factor-update'),
 used_at timestamptz CHECK(isfinite(used_at)),UNIQUE(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,user_id,factor_id) REFERENCES identity_mfa.otp_factors(tenant_id,user_id,factor_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,used_purpose,used_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(proof_id=translate(rtrim(encode(command_id,'base64'),'='),'+/','-_')),
 CHECK(num_nonnulls(used_command_id,used_purpose,used_at) IN(0,3)));
CREATE INDEX mfa_otp_factor_verification_subject ON identity_mfa.otp_factor_verifications(tenant_id,user_id,proof_id);
INSERT INTO identity_mfa.otp_factors VALUES($3,$4,$5);
INSERT INTO identity_mfa.otp_factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
 VALUES($6,$3,$4,$5,1,1,$7,'identity.mfa.otp-verify',decode(repeat('1a',64),'hex'));
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES('totp-output',$3,$4,'user','POST','identity.mfa.otp-send',decode(repeat('17',32),'hex'),$8,$9,1,$10,
 decode(repeat('15',32),'hex'),decode(repeat('16',64),'hex'));`, pgx.QueryExecModeSimpleProtocol,
		revokeKey, proofKey, string(scope.TenantID), string(scope.UserID), factor, string(verify), verifyKey, sendKey, sendObserved.fingerprint, sendObserved.scope); err != nil {
		t.Fatal("populate exact active and trusted native attribution projections", err)
	}

	type snapshot struct {
		retained string
		outputs  int
	}
	observe := func(reader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) snapshot {
		t.Helper()
		var got snapshot
		if err := reader.QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['otp_active_output_erased_cascade_id','otp_active_output_erased_generation',
 'trusted_device_revoke_output_erased_cascade_id','trusted_device_revoke_output_erased_generation']
 -CASE WHEN command_id IN($1,$2,$3) THEN ARRAY['preparation_ciphertext','preparation_ciphertext_generation'] ELSE ARRAY[]::text[] END ORDER BY command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity.request_key_mappings r),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.otp_factors f),
 (SELECT jsonb_agg(to_jsonb(v) ORDER BY proof_id) FROM identity_mfa.otp_factor_verifications v),
 (SELECT jsonb_agg(to_jsonb(v) ORDER BY proof_id) FROM identity_mfa.factor_verifications v),
 (SELECT jsonb_agg(to_jsonb(d) ORDER BY device_id) FROM identity_mfa.trusted_devices d),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id) FROM identity.user_anonymize_cascades a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY ordinal) FROM identity.user_anonymize_consumers m))::text,'UTF8')),'hex'),
 (SELECT count(*) FROM identity.commands WHERE command_id IN($1,$2,$3) AND preparation_ciphertext IS NOT NULL AND preparation_ciphertext_generation IS NOT NULL)`,
			sendKey, verifyKey, revokeKey).Scan(&got.retained, &got.outputs); err != nil || len(got.retained) != 64 {
			t.Fatal("observe original receipts, lineage, input, admission and unselected login custody", err)
		}
		return got
	}
	before := observe(pool.Raw())
	if before.outputs != 3 {
		t.Fatal("fixture must retain all three selected outputs")
	}
	install := func(source migrations.Source, constraint string) {
		t.Helper()
		history, err := source.Load(ctx)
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
			if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='identity.commands'::regclass AND conname=$1`, constraint).Scan(&validated); err != nil || validated != (i == 1) {
				t.Fatal("expansion and validation must commit separately", step.Name(), err)
			}
			if observe(pool.Raw()) != before {
				t.Fatal("composed migration changed populated original custody", step.Name())
			}
		}
	}
	install(UserAnonymizeTrustedDeviceRevokeOutputMigrationSource{Version: 24, ValidationVersion: 25}, "identity_trusted_device_revoke_output_disposition_shape")
	install(UserAnonymizeOTPActiveOutputMigrationSource{Version: 26, ValidationVersion: 27}, "identity_otp_active_output_disposition_shape")

	selection := UserAnonymizeOTPActiveOutputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7}
	for i, selected := range []struct {
		name     string
		original identity.CommandID
		observed commandObservation
	}{
		{"trusted revoke", revoke, revokeObserved},
		{"active send", send, sendObserved},
		{"active step-up verify", verify, verifyObserved},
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
						UserAnonymizeTrustedDeviceRevokeOutputSelection{Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion})
					if err != nil || got.Status != UserAnonymizeTrustedDeviceRevokeOutputStaged {
						t.Fatal("active migration lost trusted output exception", got.Status, err)
					}
				} else {
					got, err := StageUserAnonymizeOTPActiveOutputErasure(ctx, tx, scope, selected.original, selection)
					if err != nil || got.Status != UserAnonymizeOTPActiveOutputStaged {
						t.Fatal("stage exact admitted active original", got.Status, err)
					}
				}
				want := snapshot{retained: before.retained, outputs: 2 - i}
				if observe(tx) != want {
					t.Fatal("stage changed something other than selected generated output")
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
					assertOTPActiveTerminalReplay(t, ctx, pool, selected.original, selected.observed)
				}
			}
		})
	}
	// Both active erasures must preserve the predecessor's already-terminal path.
	assertOTPActiveTerminalReplay(t, ctx, pool, revoke, revokeObserved)
}
