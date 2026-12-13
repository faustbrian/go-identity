//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationNativeOTPReplacementOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true,
		anonymizeNativeOTPReplacementOutput: proveReferenceNativeOTPReplacementOutputSelection,
	}, true)
}

func proveReferenceNativeOTPReplacementOutputSelection(t *testing.T, ctx context.Context, f liveStores, config reference.StoreConfiguration, admitted identity.CommandResult, origin referenceNativeOTPReplacementOrigin) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || admitted.Binding.OperationID != "identity.user.anonymize" || receipt == nil || !receipt.LegalHold ||
		receipt.Status != identity.RevocationPending || admitted.Binding.UserID == "" ||
		admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) || origin.recover == nil {
		t.Fatal("OTP replacement output witness requires the genuine target's held administrative privacy admission and native recovery")
	}
	if _, err := identity.ParseCommandID(string(origin.command)); err != nil {
		t.Fatal("OTP replacement output witness requires the genuine original command")
	}
	scope := kernel.UserAnonymizeCascadeScope{
		TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation,
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_otp_replacement_output_disposition")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeOTPReplacementOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply OTP replacement output disposal history after genuine native initiation", err)
	}
	selection := kernel.UserAnonymizeOTPReplacementOutputSelection{
		Contract:               config.UserAnonymization.ConsumerContracts["identity/mfa"],
		RetentionPolicyVersion: config.UserAnonymization.RetentionPolicyVersion,
	}
	before := observeReferenceNativeOTPReplacementOutput(t, ctx, f.pool.Raw(), scope, origin.command)
	if !before.generated || before.marked || before.empty {
		t.Fatal("genuine original OTP replacement must retain its generated output before disposal")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	assertRecovery := func() {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := origin.recover(bounded)
		if result.Replacement != nil {
			for _, code := range result.Replacement.RecoveryMaterial.Codes {
				code.Destroy()
			}
			clear(result.Replacement.RecoveryMaterial.Codes)
		}
		if err != nil || result.CommandID != origin.command || result.Outcome != identity.CommitOutcomeCommitted ||
			result.Factor != (mfa.FactorProjection{}) || result.Replacement != nil {
			t.Fatal("native historical OTP replacement recovery lost the original commitment or disclosed replacement material", err)
		}
	}
	assertCustody := func(q referenceNativeTOTPQuery, want referenceNativeOTPReplacementOutputSnapshot) {
		t.Helper()
		if observeReferenceNativeOTPReplacementOutput(t, ctx, q, scope, origin.command) != want {
			t.Fatal("OTP replacement disposal changed the original receipt, plan, profile or unrelated method-qualified custody")
		}
		assertReferenceNativeTOTPPending(t, ctx, q, scope)
	}
	assertHistory := func(held bool) {
		t.Helper()
		assertRecovery()
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, held) != pending {
			t.Fatal("OTP replacement output disposal acknowledged MFA or changed the original pending privacy admission")
		}
	}
	stage := func(want kernel.UserAnonymizeOTPReplacementOutputStatus) pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("borrow OTP replacement output disposal transaction", err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := kernel.StageUserAnonymizeOTPReplacementOutputErasure(bounded, tx, scope, origin.command, selection)
		if err != nil || result.Status != want {
			t.Fatal("unexpected original OTP replacement output disposition", result.Status, err)
		}
		return tx
	}
	assertHistory(true)
	for range 2 {
		tx := stage(kernel.UserAnonymizeOTPReplacementOutputHeld)
		assertCustody(tx, before)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit held OTP replacement output no-op", err)
		}
		assertHistory(true)
		assertCustody(f.pool.Raw(), before)
	}

	// The disposable fixture's independent hold authority releases the hold;
	// the cleanup operation cannot grant itself that authority.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the genuine disposable OTP target's lawful hold", err)
	}
	pending.holdVersion++
	assertHistory(false)
	want := before
	want.generated, want.empty, want.marked, want.exactMarker = false, true, true, true
	want.outputDigest = before.emptyOutputDigest
	tx := stage(kernel.UserAnonymizeOTPReplacementOutputStaged)
	assertCustody(tx, want)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("roll back caller-owned OTP replacement output disposal", err)
	}
	assertCustody(f.pool.Raw(), before)
	assertHistory(false)

	for range 3 {
		tx = stage(kernel.UserAnonymizeOTPReplacementOutputStaged)
		assertCustody(tx, want)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit original OTP replacement output disposal or exact terminal retry", err)
		}
		assertHistory(false)
		assertCustody(f.pool.Raw(), want)
	}
}

type referenceNativeOTPReplacementOutputSnapshot struct {
	retainedDigest, outputDigest, emptyOutputDigest string
	generated, empty, marked, exactMarker           bool
}

func observeReferenceNativeOTPReplacementOutput(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) referenceNativeOTPReplacementOutputSnapshot {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(command) != 16 {
		t.Fatal("original OTP replacement command is not canonical")
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var result referenceNativeOTPReplacementOutputSnapshot
	var committed, supported, unrelated bool
	// Only aggregate hashes leave PostgreSQL. OTP-specific creation, proof and
	// recovery lineage selects this output; the hash retains recipient custody,
	// all other commands, OTP proofs and both methods' factor/recovery histories.
	err = q.QueryRow(bounded, `SELECT
 c.state='committed' AND c.terminal_class='committed' AND c.purpose='identity.mfa.factor-update'
  AND e.action=3 AND e.after_version=e.before_version+1 AND e.after_authority=e.before_authority
  AND n.factor_id<>e.factor_id AND n.replaces_factor_id=e.factor_id AND n.replaces_version=e.after_version
  AND v.used_purpose=c.purpose AND s.factor_method='otp' AND s.code_count BETWEEN 1 AND 64
  AND s.code_count=(SELECT count(*) FROM identity_mfa.recovery_codes k
   WHERE k.tenant_id=s.tenant_id AND k.set_id=s.set_id)
  AND NOT EXISTS(SELECT 1 FROM identity_mfa.totp_factors f
   WHERE (f.tenant_id,f.created_purpose,f.created_command_id)=(c.tenant_id,c.purpose,c.command_id)),
 COALESCE(c.preparation_profile=4 AND c.command_plan IS NOT NULL AND c.preparation_declaration IS NOT NULL
  AND c.preparation_started_generation IS NOT NULL,false),
 COALESCE(c.preparation_ciphertext IS NOT NULL AND octet_length(c.preparation_ciphertext)>0
  AND c.preparation_ciphertext_generation=c.preparation_started_generation,false),
 c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL,
 num_nonnulls(c.otp_replacement_output_erased_cascade_id,c.otp_replacement_output_erased_generation)>0,
 COALESCE(c.otp_replacement_output_erased_cascade_id=$4
  AND c.otp_replacement_output_erased_generation::text=$5,false),
 EXISTS(SELECT 1 FROM identity_mfa.totp_factors f WHERE f.tenant_id=c.tenant_id
  AND f.user_id<>e.user_id AND f.encrypted_secret IS NOT NULL),
 encode(sha256(convert_to(jsonb_build_array(c.preparation_ciphertext,c.preparation_ciphertext_generation)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(NULL::bytea,NULL::numeric)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
  'otp_replacement_output_erased_cascade_id','otp_replacement_output_erased_generation'],
 'other_commands',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.purpose,k.command_id) FROM identity.commands k
  WHERE k.tenant_id=c.tenant_id AND k.command_id<>c.command_id),
 'claims',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.command_id) FROM identity.identity_command_id_claims k
  WHERE k.tenant_id=c.tenant_id),
 'inputs',(SELECT jsonb_agg(to_jsonb(k) ORDER BY to_jsonb(k)::text) FROM identity.request_key_mappings k
  WHERE k.tenant_id=c.tenant_id),
 'otp_factors',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.user_id,k.factor_id) FROM identity_mfa.otp_factors k
  WHERE k.tenant_id=c.tenant_id),
 'totp_factors',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.user_id,k.factor_id) FROM identity_mfa.totp_factors k
  WHERE k.tenant_id=c.tenant_id),
 'authorities',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.user_id) FROM identity_mfa.factor_authorities k
  WHERE k.tenant_id=c.tenant_id),
 'recovery_sets',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.set_id) FROM identity_mfa.recovery_sets k
  WHERE k.tenant_id=c.tenant_id),
 'recovery_codes',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.set_id,k.code_index) FROM identity_mfa.recovery_codes k
  WHERE k.tenant_id=c.tenant_id),
 'otp_proofs',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.proof_id) FROM identity_mfa.otp_factor_verifications k
  WHERE k.tenant_id=c.tenant_id),
 'otp_effects',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.command_id) FROM identity_mfa.otp_factor_update_effects k
  WHERE k.tenant_id=c.tenant_id),
 'continuations',(SELECT jsonb_agg(to_jsonb(k) ORDER BY to_jsonb(k)::text) FROM identity_mfa.continuations k
  WHERE k.tenant_id=c.tenant_id),
 'audit',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(r)) ORDER BY to_jsonb(b)::text)
  FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id),
 'events',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(m)) ORDER BY to_jsonb(b)::text)
  FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
  WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id)
 )::text,'UTF8')),'hex')
 FROM identity.commands c
 JOIN identity_mfa.otp_factor_update_effects e ON (e.tenant_id,e.purpose,e.command_id)=(c.tenant_id,c.purpose,c.command_id)
 JOIN identity_mfa.otp_factors n ON (n.tenant_id,n.user_id,n.factor_id,n.created_purpose,n.created_command_id)
  =(e.tenant_id,e.user_id,e.replacement_factor_id,e.purpose,e.command_id)
 JOIN identity_mfa.otp_factors p ON (p.tenant_id,p.user_id,p.factor_id)=(e.tenant_id,e.user_id,e.factor_id)
 JOIN identity_mfa.otp_factor_verifications v ON (v.tenant_id,v.user_id,v.proof_id,v.used_command_id)
  =(e.tenant_id,e.user_id,e.proof_id,e.command_id)
 JOIN identity_mfa.recovery_sets s ON (s.tenant_id,s.user_id,s.set_id,s.factor_id,s.created_purpose,s.created_command_id)
  =(n.tenant_id,n.user_id,n.factor_id,n.factor_id,n.created_purpose,n.created_command_id)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.mfa.factor-update' AND e.user_id=$3`,
		string(scope.TenantID), command, string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(
		&committed, &supported, &result.generated, &result.empty, &result.marked, &result.exactMarker, &unrelated,
		&result.outputDigest, &result.emptyOutputDigest, &result.retainedDigest)
	if err != nil || !committed || !supported || !unrelated || result.generated == result.empty ||
		len(result.retainedDigest) != 64 || len(result.outputDigest) != 64 || len(result.emptyOutputDigest) != 64 {
		t.Fatal("genuine native OTP replacement lost supported output state, method-qualified lineage or unrelated custody", err)
	}
	return result
}
