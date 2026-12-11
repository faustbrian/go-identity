//go:build integration

package reference_test

import (
	"context"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationSignupOutput(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeSignupOutput: true,
	}, true)
}

// Releasing the current hold is permanent within this fixture; run this after
// assertions that depend on the admission's original held disposition.
func proveReferenceSignupOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		admitted.Binding.UserID == "" || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) {
		t.Fatal("signup output erasure requires the genuine held admission for a distinct target")
	}
	scope := kernel.UserAnonymizeCascadeScope{
		TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation,
	}
	worker, err := features.UserAnonymizationSignupOutput()
	if err != nil {
		t.Fatal("selected Reference signup output worker unavailable", err)
	}
	targetBefore := observeReferenceSignupOutput(t, ctx, f, scope.TenantID, scope.UserID)
	unrelatedUser := identity.UserID(admitted.Binding.ActorID)
	unrelatedBefore := observeReferenceSignupOutput(t, ctx, f, scope.TenantID, unrelatedUser)
	if !targetBefore.generated || targetBefore.marked || !unrelatedBefore.generated || unrelatedBefore.marked {
		t.Fatal("the genuine target and unrelated administrator signups must retain their own generated output")
	}
	pendingBefore := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	for range 2 {
		got, err := worker.Erase(ctx, scope)
		if err != nil || got != (kernel.UserAnonymizeSignupOutputResult{Status: kernel.UserAnonymizeSignupOutputHeld}) {
			t.Fatal("the current lawful hold did not inhibit Reference signup output erasure", err)
		}
		if observeReferenceSignupOutput(t, ctx, f, scope.TenantID, scope.UserID) != targetBefore ||
			observeReferenceSignupOutput(t, ctx, f, scope.TenantID, unrelatedUser) != unrelatedBefore ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pendingBefore {
			t.Fatal("a held retry changed generated output, retained history or pending admission")
		}
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the genuine disposable target's current hold", err)
	}
	pendingReleased := pendingBefore
	pendingReleased.holdVersion++
	if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pendingReleased {
		t.Fatal("releasing the current hold changed the original pending admission")
	}
	erased, err := worker.Erase(ctx, scope)
	if err != nil || erased != (kernel.UserAnonymizeSignupOutputResult{Status: kernel.UserAnonymizeSignupOutputStaged}) {
		t.Fatal("Reference did not commit erasure of the exact native signup output", err)
	}
	targetAfter := observeReferenceSignupOutput(t, ctx, f, scope.TenantID, scope.UserID)
	want := targetBefore
	want.generated, want.marked, want.outputDigest = false, true, targetAfter.outputDigest
	if targetAfter != want || targetAfter.outputDigest == targetBefore.outputDigest {
		t.Fatal("signup output erasure changed original input, receipt, registration, credential or effects")
	}
	var exactMarker bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL
 AND c.signup_output_erased_cascade_id=$3 AND c.signup_output_erased_generation=$4::text::numeric
 FROM identity.commands c JOIN identity.registration_bindings b USING(tenant_id,purpose,command_id)
 WHERE b.tenant_id=$1 AND b.user_id=$2 AND b.purpose='identity.password.signup'`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&exactMarker); err != nil || !exactMarker {
		t.Fatal("Reference returned before the exact signup output erasure marker was committed", err)
	}
	reopened, err := features.UserAnonymizationSignupOutput()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := reopened.Erase(ctx, scope)
		if err != nil || got != erased || observeReferenceSignupOutput(t, ctx, f, scope.TenantID, scope.UserID) != targetAfter {
			t.Fatal("an exact Reference retry lost committed disposition or changed terminal signup custody", err)
		}
		if observeReferenceSignupOutput(t, ctx, f, scope.TenantID, unrelatedUser) != unrelatedBefore ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pendingReleased {
			t.Fatal("signup output erasure changed unrelated signup custody or acknowledged the pending cascade")
		}
	}
}

type referenceSignupOutputSnapshot struct {
	retainedDigest, outputDigest string
	generated, marked            bool
}

func observeReferenceSignupOutput(t *testing.T, ctx context.Context, f liveStores, tenant identity.TenantID, user identity.UserID) referenceSignupOutputSnapshot {
	t.Helper()
	var result referenceSignupOutputSnapshot
	var committed, supported, input, credential bool
	// Only the generated output pair and its exact erasure marker may differ.
	// Hash custody in PostgreSQL so verifier and encrypted input bytes never
	// leave the database or appear in failure output.
	err := f.pool.Raw().QueryRow(ctx, `SELECT
 c.state='committed' AND c.terminal_class='committed' AND NOT b.accepted_only,
 COALESCE(c.preparation_profile BETWEEN 1 AND 4 AND c.command_plan IS NOT NULL AND c.preparation_started_generation IS NOT NULL,false),
 c.preparation_ciphertext IS NOT NULL AND octet_length(c.preparation_ciphertext)>0
 AND c.preparation_ciphertext_generation=c.preparation_started_generation,
 c.signup_output_erased_cascade_id IS NOT NULL OR c.signup_output_erased_generation IS NOT NULL,
 EXISTS(SELECT 1 FROM identity.request_key_mappings m WHERE m.tenant_id=c.tenant_id AND m.command_id=c.command_id AND m.request_preparation_ciphertext IS NOT NULL),
 EXISTS(SELECT 1 FROM identity_password.credentials p WHERE (p.tenant_id,p.user_id,p.credential_id)=(b.tenant_id,b.user_id,b.credential_id) AND p.encoded_hash IS NOT NULL),
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','signup_output_erased_cascade_id','signup_output_erased_generation'],
 'input',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM identity.request_key_mappings m WHERE m.tenant_id=c.tenant_id AND m.command_id=c.command_id),
 'registration',to_jsonb(b),
 'credential',(SELECT to_jsonb(p) FROM identity_password.credentials p WHERE (p.tenant_id,p.user_id,p.credential_id)=(b.tenant_id,b.user_id,b.credential_id)),
 'identifiers',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.identifier_id) FROM identity.identifiers i WHERE i.tenant_id=b.tenant_id AND i.user_id=b.user_id),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY to_jsonb(d)::text) FROM identity.delivery_intents d WHERE d.tenant_id=c.tenant_id AND d.command_id=c.command_id),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM capability_identity_one_use g WHERE g.origin_command_id=translate(rtrim(encode(c.command_id,'base64'),'='),'+/','-_')),
 'audit',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(a),to_jsonb(r)) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a JOIN audit.records r ON r.record_id=a.event_id WHERE a.tenant_id=c.tenant_id AND a.command_id=c.command_id),
 'events',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(e),to_jsonb(m)) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e JOIN public.outbox_messages m ON m.id=e.effect_id WHERE e.tenant_id=c.tenant_id AND e.command_id=c.command_id)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(c.preparation_ciphertext,c.preparation_ciphertext_generation)::text,'UTF8')),'hex')
 FROM identity.registration_bindings b JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE b.tenant_id=$1 AND b.user_id=$2 AND b.purpose='identity.password.signup'`,
		string(tenant), string(user)).Scan(&committed, &supported, &result.generated, &result.marked, &input, &credential, &result.retainedDigest, &result.outputDigest)
	if err != nil || !committed || !supported || !input || !credential || len(result.retainedDigest) != 64 || len(result.outputDigest) != 64 {
		t.Fatal("genuine native signup lost committed receipt, supported preparation, retained input or verifier custody", err)
	}
	return result
}

type referenceSignupOutputAdmissionSnapshot struct {
	retainedDigest string
	holdVersion    uint64
}

func observeReferenceSignupOutputAdmission(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, held bool) referenceSignupOutputAdmissionSnapshot {
	t.Helper()
	var pending bool
	var result referenceSignupOutputAdmissionSnapshot
	err := f.pool.Raw().QueryRow(ctx, `SELECT
 u.status='suspended' AND u.privacy_disposition='anonymization-pending' AND u.legal_hold=$5 AND a.state='pending',
 u.legal_hold_version::bigint,
 encode(sha256(convert_to(jsonb_build_object(
 'account',to_jsonb(u)-ARRAY['legal_hold','legal_hold_version'],
 'cascade',to_jsonb(a),
 'consumers',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.ordinal) FROM identity.user_anonymize_consumers m WHERE (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)),
 'admission',(SELECT to_jsonb(c) FROM identity.commands c WHERE c.tenant_id=a.tenant_id AND c.purpose='identity.user.anonymize' AND c.command_id=a.command_key),
 'audit',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM audit.identity_command_bindings b WHERE b.tenant_id=a.tenant_id AND b.command_id=a.command_key),
 'events',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM public.identity_outbox_bindings b WHERE b.tenant_id=a.tenant_id AND b.command_id=a.command_key)
 )::text,'UTF8')),'hex')
 FROM identity.users u JOIN identity.user_anonymize_cascades a USING(tenant_id,user_id)
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND a.cascade_id=$3 AND a.generation=$4::text::numeric`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), held).Scan(&pending, &result.holdVersion, &result.retainedDigest)
	if err != nil || !pending || result.holdVersion == 0 || len(result.retainedDigest) != 64 {
		t.Fatal("signup output erasure changed the account fence or completed the pending admission", err)
	}
	return result
}
