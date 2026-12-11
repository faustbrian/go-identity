//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// Borrow the real reset and pending admission after the queued-delivery proof.
// The controlled fixture hold follows the native reset-output test's lineage:
// placing it advances privacy, while releasing it advances only hold version.
func proveReferenceResetRequestOutputSweep(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope, command identity.CommandID) {
	t.Helper()
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
	if err != nil || len(key) != 16 {
		t.Fatal("reset output cleanup requires the original native command")
	}
	worker, err := features.UserAnonymizationPasswordResetRequestOutputs()
	if err != nil {
		t.Fatal("selected Reference reset request output worker unavailable", err)
	}
	observe := func() referenceResetRequestOutputSnapshot {
		t.Helper()
		var result referenceResetRequestOutputSnapshot
		var original, pending bool
		err := f.pool.Raw().QueryRow(ctx, referenceResetRequestOutputCustodySQL,
			string(scope.TenantID), key, string(scope.UserID), string(command), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(
			&original, &pending, &result.retainedDigest, &result.outputDigest, &result.generated, &result.marked, &result.exactMarker)
		if err != nil || !original || !pending || len(result.retainedDigest) != 64 || len(result.outputDigest) != 64 {
			t.Fatal("original reset lost native grant, retired delivery, retained custody or pending admission", err)
		}
		return result
	}
	before := observe()
	if !before.generated || before.marked || before.exactMarker {
		t.Fatal("genuine ordinary reset must retain its original generated output before cleanup")
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users u
 SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND NOT u.legal_hold
 AND u.status='suspended' AND u.privacy_disposition='anonymization-pending'
 AND EXISTS(SELECT 1 FROM identity.user_anonymize_cascades a
  WHERE a.tenant_id=u.tenant_id AND a.user_id=u.user_id AND a.cascade_id=$3 AND a.generation=$4::text::numeric
  AND a.state='pending' AND a.user_version=u.version AND a.authority_version=u.authority_version)`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("place only the exact pending reset target's current hold", err)
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	for range 2 {
		got, err := worker.Sweep(ctx, scope, "", 1)
		if err != nil || got != (reference.UserAnonymizationPasswordResetRequestOutputSweepResult{Held: true}) ||
			observe() != before || observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pending {
			t.Fatal("held reset request output sweep changed output, custody, admission or cursor", err)
		}
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users u
 SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND u.legal_hold AND u.legal_hold_version=$5::text::numeric
 AND EXISTS(SELECT 1 FROM identity.user_anonymize_cascades a
  WHERE a.tenant_id=u.tenant_id AND a.user_id=u.user_id AND a.cascade_id=$3 AND a.generation=$4::text::numeric AND a.state='pending')`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), strconv.FormatUint(pending.holdVersion, 10)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the exact reset target's current fixture hold", err)
	}
	pending.holdVersion++
	if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("releasing the reset target's hold changed the original pending admission")
	}
	want := reference.UserAnonymizationPasswordResetRequestOutputSweepResult{NextAfter: command, Disposed: 1}
	if got, err := worker.Sweep(ctx, scope, "", 1); err != nil || got != want {
		t.Fatal("bounded Reference sweep did not dispose exactly the original reset request output", err)
	}
	after := observe()
	wantCustody := before
	wantCustody.outputDigest = after.outputDigest
	wantCustody.generated, wantCustody.marked, wantCustody.exactMarker = false, true, true
	if after != wantCustody || after.outputDigest == before.outputDigest ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("reset request output disposal changed fields outside its ciphertext pair and exact marker")
	}
	reopened, err := features.UserAnonymizationPasswordResetRequestOutputs()
	if err != nil {
		t.Fatal("reopen the selected reset request output worker", err)
	}
	for range 2 {
		got, err := reopened.Sweep(ctx, scope, "", 1)
		if err != nil || got != want || observe() != after ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("exact reset request output retry changed retained custody or acknowledged the pending lifecycle", err)
		}
	}
	if got, err := reopened.Sweep(ctx, scope, command, 1); err != nil ||
		got != (reference.UserAnonymizationPasswordResetRequestOutputSweepResult{}) || observe() != after ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("exhausted reset request output cursor repeated work or changed pending custody", err)
	}
}

type referenceResetRequestOutputSnapshot struct {
	retainedDigest, outputDigest   string
	generated, marked, exactMarker bool
}

// Only opaque digests leave PostgreSQL; retain each known owner's entire row,
// excluding just the selected command's output pair and disposition marker.
const referenceResetRequestOutputCustodySQL = `SELECT
 j.state='committed' AND j.terminal_class='committed' AND j.preparation_profile=2 AND j.command_plan IS NOT NULL
 AND (SELECT count(*) FROM public.capability_identity_one_use g
  JOIN identity.identity_command_id_claims c ON c.tenant_id=g.tenant_id AND c.command_id=j.command_id AND c.purpose=j.purpose
  WHERE g.tenant_id=$1 AND g.subject_id=$3 AND g.purpose='identity.password.reset-complete' AND g.origin_command_id=$4
  AND NOT c.retired AND g.origin_fingerprint=c.fingerprint AND g.origin_generation=j.generation)=1
 AND EXISTS(SELECT 1 FROM identity.delivery_intents d WHERE d.tenant_id=$1 AND d.command_id=$2 AND d.command_purpose=j.purpose
  AND d.effect_index=0 AND d.state='cancelled' AND d.ciphertext IS NULL AND d.envelope_key_id IS NULL AND d.payload_erased_at IS NOT NULL),
 EXISTS(SELECT 1 FROM identity.user_anonymize_cascades a JOIN identity.users u USING(tenant_id,user_id)
  WHERE a.tenant_id=$1 AND a.user_id=$3 AND a.cascade_id=$5 AND a.generation=$6::text::numeric
  AND a.state='pending' AND u.status='suspended' AND u.privacy_disposition='anonymization-pending'),
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
  'password_reset_request_output_erased_cascade_id','password_reset_request_output_erased_generation'],
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id=$2),
 'request',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM identity.request_key_mappings r WHERE r.tenant_id=$1 AND r.command_id=$2),
 'grant',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.capability_id) FROM public.capability_identity_one_use g
  WHERE g.tenant_id=$1 AND g.subject_id=$3 AND g.purpose='identity.password.reset-complete' AND g.origin_command_id=$4),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.deployment,d.effect_id) FROM identity.delivery_intents d
  WHERE d.tenant_id=$1 AND d.command_id=$2 AND d.command_purpose=j.purpose),
 'audit',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(a)) ORDER BY b.event_id)
  FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id WHERE b.tenant_id=$1 AND b.command_id=$2),
 'events',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(e)) ORDER BY b.effect_id)
  FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id WHERE b.tenant_id=$1 AND b.command_id=$2)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation)::text,'UTF8')),'hex'),
 j.preparation_ciphertext IS NOT NULL AND octet_length(j.preparation_ciphertext)>0
 AND j.preparation_ciphertext_generation=j.preparation_started_generation,
 j.password_reset_request_output_erased_cascade_id IS NOT NULL OR j.password_reset_request_output_erased_generation IS NOT NULL,
 COALESCE(j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL
 AND j.password_reset_request_output_erased_cascade_id=$5 AND j.password_reset_request_output_erased_generation=$6::text::numeric,false)
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.password.reset-request' AND j.command_id=$2`
