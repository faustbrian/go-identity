//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// Reuse the output fixture's two genuine HTTPS originals and safe recoveries.
// Both generated outputs must already be erased: input discovery must not
// depend on the presence of output that another owner has lawfully disposed.
func proveReferencePhoneResetRequestInputSweep(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope, originalIDs []string, assertRecoveries func()) {
	t.Helper()
	if len(originalIDs) != 2 || originalIDs[0] >= originalIDs[1] || assertRecoveries == nil {
		t.Fatal("phone input sweep requires the existing two-original fixture and safe receipt recoveries")
	}
	worker, err := features.UserAnonymizationPhoneResetRequestInputs()
	if err != nil || worker == nil {
		t.Fatal("selected phone request input worker unavailable", err)
	}
	commands := make([]identity.CommandID, len(originalIDs))
	keys := make([][]byte, len(originalIDs))
	for i, original := range originalIDs {
		commands[i], err = identity.ParseCommandID(original)
		if err != nil {
			t.Fatal("genuine input original lost its canonical command identity", err)
		}
		keys[i], err = base64.RawURLEncoding.Strict().DecodeString(original)
		if err != nil {
			t.Fatal(err)
		}
	}
	observe := func(index int) referencePhoneResetRequestInputSnapshot {
		t.Helper()
		var result referencePhoneResetRequestInputSnapshot
		var committed, outputErased, prepared, unambiguous bool
		err := f.pool.Raw().QueryRow(ctx, referencePhoneResetRequestInputCustodySQL,
			string(scope.TenantID), keys[index], string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), originalIDs).Scan(
			&committed, &outputErased, &prepared, &unambiguous,
			&result.inputPresent, &result.marked, &result.exactMarker, &result.retainedDigest, &result.inputDigest)
		if err != nil || !committed || !outputErased || !prepared || !unambiguous || len(result.retainedDigest) != 64 || len(result.inputDigest) != 64 {
			t.Fatal("phone input original lost committed receipt, erased output, keyed preparation or canonical grant custody", err)
		}
		return result
	}
	before := make([]referencePhoneResetRequestInputSnapshot, len(originalIDs))
	for i := range originalIDs {
		before[i] = observe(i)
		if !before[i].inputPresent || before[i].marked || before[i].exactMarker {
			t.Fatal("both genuine originals must retain their keyed inputs after generated-output erasure")
		}
	}
	assertCustody := func(disposed int) {
		t.Helper()
		for i := range originalIDs {
			got := observe(i)
			want := before[i]
			if i < disposed {
				want.inputPresent, want.marked, want.exactMarker = false, true, true
				want.inputDigest = got.inputDigest
				if got.inputDigest == before[i].inputDigest {
					t.Fatal("input disposition retained its original ciphertext and marker digest")
				}
			}
			if got != want {
				t.Fatal("bounded phone input page changed an unvisited input, erased output or retained owner custody")
			}
		}
		assertRecoveries()
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold AND status='suspended' AND privacy_disposition='anonymization-pending'`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("place only the actual pending phone input target's current hold", err)
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	for range 2 {
		got, err := worker.Sweep(ctx, scope, "", 1)
		if err != nil || got != (reference.UserAnonymizationPhoneResetRequestInputSweepResult{Held: true}) {
			t.Fatal("held phone input sweep exposed a cursor, drained state or disposition", err)
		}
		assertCustody(0)
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pending {
			t.Fatal("held phone input sweep changed the pending admission")
		}
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the actual phone input fixture hold", err)
	}
	pending.holdVersion++
	assertPending := func() {
		t.Helper()
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("phone input disposition acknowledged Password cleanup or advanced the pending account lifecycle")
		}
	}
	assertPending()
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if got, err := worker.Sweep(cancelled, scope, "", 1); !errors.Is(err, context.Canceled) || got != (reference.UserAnonymizationPhoneResetRequestInputSweepResult{}) {
		t.Fatal("cancelled phone input sweep exposed progress", err)
	}
	assertCustody(0)
	assertPending()
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.request_key_mappings ADD CONSTRAINT reference_phone_request_input_fixture_stop CHECK(request_preparation_erased_by IS NULL) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	got, failed := worker.Sweep(ctx, scope, "", 1)
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.request_key_mappings DROP CONSTRAINT reference_phone_request_input_fixture_stop`); err != nil {
		t.Fatal("remove disposable input failure constraint", err)
	}
	if failed == nil || got != (reference.UserAnonymizationPhoneResetRequestInputSweepResult{}) {
		t.Fatal("failed input transition exposed a cursor or drained state", failed)
	}
	assertCustody(0)
	assertPending()
	first, second := commands[0], commands[1]
	firstPage := reference.UserAnonymizationPhoneResetRequestInputSweepResult{NextAfter: first, Disposed: 1}
	if got, err := worker.Sweep(ctx, scope, "", 1); err != nil || got != firstPage {
		t.Fatal("limit-one input page did not erase exactly the first genuine original after output erasure", err)
	}
	assertCustody(1)
	assertPending()
	afterFirst := observe(0)
	reopened, err := features.UserAnonymizationPhoneResetRequestInputs()
	if err != nil || reopened == nil {
		t.Fatal("reopen selected phone request input worker", err)
	}
	// Input discovery re-emits originals regardless of input disposition. The
	// identical committed native marker is a staged observation, not new work.
	for range 2 {
		got, err := reopened.Sweep(ctx, scope, "", 1)
		if err != nil || got != firstPage || observe(0) != afterFirst {
			t.Fatal("first input page retry lost its exact marker, inspected cursor or bounded continuation", err)
		}
		assertCustody(1)
		assertPending()
	}
	secondPage := reference.UserAnonymizationPhoneResetRequestInputSweepResult{NextAfter: second, Drained: true, Disposed: 1}
	if got, err := reopened.Sweep(ctx, scope, first, 1); err != nil || got != secondPage {
		t.Fatal("second input page skipped the remaining genuine original after both outputs were erased", err)
	}
	assertCustody(2)
	assertPending()
	afterSecond := observe(1)
	if got, err := reopened.Sweep(ctx, scope, first, 1); err != nil || got != secondPage || observe(1) != afterSecond {
		t.Fatal("second input page retry changed exact committed custody or lost its final inspected cursor", err)
	}
	if got, err := reopened.Sweep(ctx, scope, second, 1); err != nil || got != (reference.UserAnonymizationPhoneResetRequestInputSweepResult{Drained: true}) {
		t.Fatal("exhausted phone input cursor repeated work or failed to drain", err)
	}
	assertCustody(2)
	assertPending()
}

type referencePhoneResetRequestInputSnapshot struct {
	retainedDigest, inputDigest       string
	inputPresent, marked, exactMarker bool
}

// Only opaque digests and presence/exact-marker predicates leave PostgreSQL.
// Both original input pairs are excluded from the retained digest; each is
// asserted separately so the first page cannot silently dispose the second.
const referencePhoneResetRequestInputCustodySQL = `SELECT
 j.state='committed' AND j.terminal_class='committed' AND j.preparation_profile=2
 AND j.command_plan IS NOT NULL AND NOT k.retired,
 COALESCE(j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL
 AND j.phone_reset_request_output_erased_cascade_id=$4 AND j.phone_reset_request_output_erased_generation=$5::text::numeric,false),
 m.request_preparation_identity IS NOT NULL AND octet_length(m.request_preparation_identity)>0,
 1=(SELECT count(*) FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.subject_id=$3
 AND g.purpose='identity.phone.password-reset-complete'
 AND g.origin_command_id=translate(rtrim(encode($2::bytea,'base64'),'='),'+/','-_')
 AND g.origin_fingerprint=k.fingerprint AND g.origin_generation=j.generation),
 m.request_preparation_ciphertext IS NOT NULL,
 m.request_preparation_erased_by IS NOT NULL,
 COALESCE(m.request_preparation_erased_by=a.command_key,false),
 encode(sha256(convert_to(jsonb_build_object(
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c WHERE c.tenant_id=$1),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1),
 'inputs',(SELECT jsonb_agg(CASE WHEN r.route_id='identity.phone.password-reset-request'
  AND translate(rtrim(encode(r.command_id,'base64'),'='),'+/','-_')=ANY($6::text[])
  THEN to_jsonb(r)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'] ELSE to_jsonb(r) END
  ORDER BY to_jsonb(r)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'])
  FROM identity.request_key_mappings r WHERE r.tenant_id=$1),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.capability_id) FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.subject_id=$3),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.effect_id) FROM identity.delivery_intents d WHERE d.tenant_id=$1),
 'otp',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.challenge_id) FROM otp_store.challenges o WHERE o.tenant_id=$1),
 'material',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.user_id,p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1),
 'phone',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.identifier_id) FROM identity.identifiers p WHERE p.tenant_id=$1 AND p.user_id=$3 AND p.kind='phone'),
 'totp',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.factor_id) FROM identity_mfa.totp_factors f WHERE f.tenant_id=$1 AND f.user_id=$3),
 'factor_authority',(SELECT to_jsonb(f) FROM identity_mfa.factor_authorities f WHERE f.tenant_id=$1 AND f.user_id=$3),
 'risk',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.record_id) FROM risk_store.issued_evidence r WHERE r.tenant_id=$1 AND r.user_id=$3),
 'audit',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM audit.identity_command_bindings b WHERE b.tenant_id=$1),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e WHERE e.tenant_id=$1)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(m.request_preparation_ciphertext,m.request_preparation_erased_by)::text,'UTF8')),'hex')
 FROM identity.commands j
 JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 JOIN identity.request_key_mappings m ON (m.tenant_id,m.route_id,m.command_id)=(j.tenant_id,j.purpose,j.command_id)
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=j.tenant_id AND a.user_id=$3 AND a.cascade_id=$4 AND a.generation=$5::text::numeric
 WHERE j.tenant_id=$1 AND j.purpose='identity.phone.password-reset-request' AND j.command_id=$2
 AND m.actor_kind='service-account' AND m.method='POST'`
