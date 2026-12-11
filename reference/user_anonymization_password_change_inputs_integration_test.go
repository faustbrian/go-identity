//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationPasswordChangeInputs(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordChangeInputs: true, anonymizePendingStatus: true,
	}, true)
}

// Releasing the current hold is permanent within this fixture; run this after
// every assertion that depends on the admission's original held disposition.
func proveReferencePasswordChangeInputSweep(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, prepared referenceAnonymizationPasswordChangeOutput, admitted identity.CommandResult) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		prepared.original.CommandID == "" || prepared.query.TenantID != admitted.Binding.TenantID || prepared.query.UserID != admitted.Binding.UserID ||
		admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) {
		t.Fatal("input cleanup requires the original real keyed change and held admission for a distinct target")
	}
	if worker, err := features.UserAnonymizationPasswordChangeOutputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("input-only selection enabled the generated-output worker", err)
	}
	worker, err := features.UserAnonymizationPasswordChangeInputs()
	if err != nil {
		t.Fatal("selected Reference password-change input worker unavailable", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{
		TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation,
	}
	before := observeReferencePasswordChangeInput(t, ctx, f, prepared, admitted)
	if !before.inputPresent || before.marked || before.exactMarker {
		t.Fatal("the genuine keyed password change must retain its original prepared input")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	for range 2 {
		got, err := worker.Sweep(ctx, scope, "", 1)
		if err != nil || got != (reference.UserAnonymizationPasswordChangeInputSweepResult{Held: true}) {
			t.Fatal("the current lawful hold did not inhibit real password-change input disposition", err)
		}
		if observeReferencePasswordChangeInput(t, ctx, f, prepared, admitted) != before ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pending {
			t.Fatal("held dispatch changed the original input, generated output, retained history or pending admission")
		}
		prepared.assertRecovery(t, ctx, features)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the genuine disposable target's current hold", err)
	}
	pending.holdVersion++
	if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("releasing the current hold changed the original pending admission")
	}
	want := reference.UserAnonymizationPasswordChangeInputSweepResult{NextAfter: prepared.original.CommandID, Disposed: 1}
	got, err := worker.Sweep(ctx, scope, "", 1)
	if err != nil || got != want {
		t.Fatal("bounded Reference dispatch did not commit the exact original input disposition", err)
	}
	after := observeReferencePasswordChangeInput(t, ctx, f, prepared, admitted)
	wantCustody := before
	wantCustody.inputPresent, wantCustody.marked, wantCustody.exactMarker = false, true, true
	wantCustody.inputDigest = after.inputDigest
	if after != wantCustody || after.inputDigest == before.inputDigest {
		t.Fatal("input disposition lost its exact committed admission marker or changed generated output and retained custody")
	}
	prepared.assertRecovery(t, ctx, features)
	reopened, err := features.UserAnonymizationPasswordChangeInputs()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := reopened.Sweep(ctx, scope, "", 1)
		if err != nil || got != want || observeReferencePasswordChangeInput(t, ctx, f, prepared, admitted) != after {
			t.Fatal("an exact Reference retry lost committed input disposition or changed terminal custody", err)
		}
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("input-only dispatch acknowledged a consumer or changed the original pending admission")
		}
		prepared.assertRecovery(t, ctx, features)
	}
	got, err = reopened.Sweep(ctx, scope, prepared.original.CommandID, 1)
	if err != nil || got != (reference.UserAnonymizationPasswordChangeInputSweepResult{}) ||
		observeReferencePasswordChangeInput(t, ctx, f, prepared, admitted) != after ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("the bounded input cursor did not drain without repeating work or advancing the pending lifecycle", err)
	}
	prepared.assertRecovery(t, ctx, features)
}

type referencePasswordChangeInputSnapshot struct {
	retainedDigest, inputDigest       string
	inputPresent, marked, exactMarker bool
}

func observeReferencePasswordChangeInput(t *testing.T, ctx context.Context, f liveStores, prepared referenceAnonymizationPasswordChangeOutput, admitted identity.CommandResult) referencePasswordChangeInputSnapshot {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(prepared.original.CommandID))
	if err != nil {
		t.Fatal("original keyed password-change command is unavailable", err)
	}
	marker, err := base64.RawURLEncoding.Strict().DecodeString(string(admitted.Binding.CommandID))
	if err != nil {
		t.Fatal("original anonymization admission command is unavailable", err)
	}
	var result referencePasswordChangeInputSnapshot
	var committed, output, preparation, replacement, signups, credentials, pending bool
	// Only the original input ciphertext and admission marker may differ. Digest
	// the genuine fixture's custody in PostgreSQL so no retained secrets leave it.
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 j.state='committed' AND j.terminal_class='committed',
 j.preparation_ciphertext IS NOT NULL AND octet_length(j.preparation_ciphertext)>0
 AND j.preparation_ciphertext_generation=j.preparation_started_generation,
 m.request_preparation_identity IS NOT NULL AND octet_length(m.request_preparation_identity)>0,
 m.request_preparation_ciphertext IS NOT NULL,
 m.request_preparation_erased_by IS NOT NULL,
 COALESCE(m.request_preparation_erased_by=$5,false),
 r.user_id=$4,
 2=(SELECT count(*) FROM identity.registration_bindings b JOIN identity.commands c USING(tenant_id,purpose,command_id)
  WHERE b.tenant_id=$1 AND b.user_id IN ($4,$6) AND b.purpose='identity.password.signup'
  AND c.state='committed' AND c.terminal_class='committed' AND NOT b.accepted_only),
 2=(SELECT count(*) FROM identity_password.credentials p JOIN identity.credential_references c USING(tenant_id,user_id,credential_id)
  WHERE p.tenant_id=$1 AND p.user_id IN ($4,$6) AND p.encoded_hash IS NOT NULL AND p.version=c.version),
 EXISTS(SELECT 1 FROM identity.user_anonymize_cascades a
  WHERE a.tenant_id=$1 AND a.user_id=$4 AND a.command_key=$5 AND a.state='pending'
  AND NOT EXISTS(SELECT 1 FROM identity.user_anonymize_consumer_applications p
   WHERE (p.tenant_id,p.cascade_id,p.generation)=(a.tenant_id,a.cascade_id,a.generation))),
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j),
 'input',to_jsonb(m)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'],
 'other_inputs',(SELECT jsonb_agg(to_jsonb(k) ORDER BY to_jsonb(k)::text) FROM identity.request_key_mappings k
  WHERE k.tenant_id=$1 AND k.actor_id IN ($4,$6) AND k.command_id<>$2),
 'kernel_replacement',(SELECT to_jsonb(k) FROM identity.credential_replacements k WHERE k.tenant_id=$1 AND k.command_id=$3),
 'native_replacement',to_jsonb(r),
 'proof',(SELECT to_jsonb(p) FROM identity_password.reauthentication_records p WHERE p.tenant_id=$1 AND p.consumed_command_id=$2),
 'credential_references',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.user_id,c.credential_id) FROM identity.credential_references c
  WHERE c.tenant_id=$1 AND c.user_id IN ($4,$6)),
 'native_credentials',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.user_id,p.credential_id) FROM identity_password.credentials p
  WHERE p.tenant_id=$1 AND p.user_id IN ($4,$6)),
 'registrations',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(c)) ORDER BY b.user_id)
  FROM identity.registration_bindings b JOIN identity.commands c USING(tenant_id,purpose,command_id)
  WHERE b.tenant_id=$1 AND b.user_id IN ($4,$6) AND b.purpose='identity.password.signup'),
 'unrelated_user',(SELECT to_jsonb(u) FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$6),
 'audit',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(a),to_jsonb(e)) ORDER BY to_jsonb(a)::text)
  FROM audit.identity_command_bindings a JOIN audit.records e ON e.record_id=a.event_id WHERE a.tenant_id=$1 AND a.command_id=$2),
 'events',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(e)) ORDER BY to_jsonb(b)::text)
  FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id WHERE b.tenant_id=$1 AND b.command_id=$2)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(m.request_preparation_ciphertext,m.request_preparation_erased_by)::text,'UTF8')),'hex')
 FROM identity.commands j
 JOIN identity.request_key_mappings m ON (m.tenant_id,m.route_id,m.command_id)=(j.tenant_id,j.purpose,j.command_id)
 JOIN identity_password.replacements r ON (r.tenant_id,r.purpose,r.command_id)=(j.tenant_id,j.purpose,j.command_id)
 WHERE j.tenant_id=$1 AND j.purpose='identity.password.change' AND j.command_id=$2
 AND m.actor_id=$4 AND m.actor_kind='user' AND m.method='POST'`,
		string(prepared.query.TenantID), command, string(prepared.original.CommandID), string(prepared.query.UserID), marker, string(admitted.Binding.ActorID)).Scan(
		&committed, &output, &preparation, &result.inputPresent, &result.marked, &result.exactMarker, &replacement, &signups, &credentials, &pending,
		&result.retainedDigest, &result.inputDigest)
	if err != nil || !committed || !output || !preparation || !replacement || !signups || !credentials || !pending || len(result.retainedDigest) != 64 || len(result.inputDigest) != 64 {
		t.Fatal("genuine native change lost output, receipt, input preparation, replacement or pending context custody", err)
	}
	return result
}
