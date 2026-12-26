//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"reflect"
	"strconv"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// Borrow the genuine successful HTTPS journey's original result and recovery
// scope. Run after its real replacement-password login assertions. Admission is
// the public authenticated administrator flow, not a synthetic pending cascade.
// The supplied callbacks retain their selected native owners: sweep commits one
// bounded page, and replayAfterErasure checks the original initiating HTTP retry
// fails closed without rerunning providers or generating replacement effects.
func proveReferencePhoneResetOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, policy *referenceUserAnonymizationPolicy, client *http.Client, base, origin string, messages <-chan string, original phone.PasswordResetCompleteResult, query identity.RecoveryQuery, caller authorization.DecisionContext, replayAfterErasure func(t *testing.T), sweep func(context.Context, kernel.UserAnonymizeCascadeScope, identity.CommandID, int) (reference.UserAnonymizationPasswordResetCompletionOutputSweepResult, error), durable *referencePhoneResetCompletionOutputDurableFixture) {
	t.Helper()
	if original.Validate() != nil || original.Outcome != identity.CommitOutcomeCommitted || original.CommandID != query.CommandID ||
		query.OperationID != "identity.phone.password-reset-complete" || query.TenantID != otpTenant || query.UserID == "" || query.RecordID == "" ||
		caller.Request.Action != authorization.Action(query.OperationID) || caller.Request.Resource.ID != authorization.ResourceID(query.UserID) ||
		identity.ActorID(caller.Request.Subject.ID) != query.ActorID || caller.Request.Subject.Kind != query.ActorKind || policy == nil || replayAfterErasure == nil || sweep == nil {
		t.Fatal("phone output proof requires the genuine committed result, exact original recovery scope and selected callbacks")
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("genuine phone completion lost its native command identity")
	}
	reset, err := features.PhonePasswordReset()
	if err != nil {
		t.Fatal("selected native phone reset recovery owner unavailable", err)
	}
	recoveryCaller := caller.Clone()
	assertRecovery := func() {
		t.Helper()
		if recovered, err := reset.RecoverPasswordResetComplete(ctx, query, recoveryCaller); err != nil || recovered != original {
			t.Fatal("authorized proof-free phone recovery lost its exact original committed receipt", err)
		}
	}
	assertRecovery()
	var eligible bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT j.state='committed' AND j.terminal_class='committed'
 AND j.preparation_profile=4 AND j.preparation_declaration IS NOT NULL AND j.command_plan IS NOT NULL AND j.preparation_ciphertext IS NOT NULL
 AND j.preparation_ciphertext_generation=j.preparation_started_generation
 AND EXISTS(SELECT 1 FROM identity_password.replacements r
  WHERE (r.tenant_id,r.purpose,r.command_id)=(j.tenant_id,j.purpose,j.command_id) AND r.user_id=$3 AND r.credential_id=$4)
 AND EXISTS(SELECT 1 FROM identity.credential_replacements r WHERE r.tenant_id=j.tenant_id AND r.command_key=j.command_id AND r.user_id=$3)
 AND EXISTS(SELECT 1 FROM session_store.password_resets s WHERE s.tenant_id=j.tenant_id AND s.command_id=j.command_id AND s.user_id=$3 AND s.purpose=j.purpose)
 AND EXISTS(SELECT 1 FROM otp_store.challenges o WHERE o.tenant_id=j.tenant_id AND o.consumer_command_id=j.command_id AND o.consumer_purpose=j.purpose AND o.subject_id=$3 AND o.state='finalized')
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.phone.password-reset-complete' AND j.command_id=$2`,
		string(query.TenantID), command, string(query.UserID), query.RecordID).Scan(&eligible); err != nil || !eligible {
		t.Fatal("original phone completion lacks genuine output, replacement, session or consumed SMS custody", err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorWire := referenceImpersonationAdminPrepared(t, ctx, &transport, base, origin, features, workers, messages, "phone-reset-output-admin", nil)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorWire)
	csrf, err := session.ParseCSRFToken(actorWire)
	if err != nil || len(actorCookies) != 1 || actor.user == "" || actor.user == query.UserID {
		t.Fatal("phone output admission requires an independently authenticated administrator")
	}
	admin := reference.AdminUserAnonymizeSession{Cookie: auth.NewBearerCredential(actorCookies[0].Value), CSRF: csrf}
	policy.admin, policy.target = actor.user, query.UserID
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold AND status='active' AND privacy_disposition='idle'`,
		string(query.TenantID), string(query.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("place only the real disposable phone target's lawful hold", err)
	}
	owner, err := features.UserAnonymization()
	if err != nil {
		t.Fatal("selected real administrative privacy owner unavailable", err)
	}
	adminPassword, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer adminPassword.Destroy()
	privacyKey, err := identity.NewIdempotencyKey([]byte("reference-phone-reset-output-held-admission"))
	if err != nil {
		t.Fatal(err)
	}
	privacyRequest := reference.AdminUserAnonymizeKeyRequest{IdempotencyKey: privacyKey, TenantID: query.TenantID, TargetID: query.UserID,
		Reason: "retention-expired", Password: adminPassword, Network: "127.0.0.1", Device: "reference-phone-reset-output-admission"}
	admitted, err := owner.RequestKeyed(ctx, privacyRequest, admin)
	if err != nil || admitted.Outcome != identity.CommitOutcomeCommitted || admitted.Binding.ActorID != identity.ActorID(actor.user) || admitted.Binding.UserID != query.UserID ||
		admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold || admitted.UserAnonymize.Status != identity.RevocationPending {
		t.Fatal("real administrative admission did not retain the phone target's original held pending marker", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	if durable != nil {
		durable.prove(t, ctx, f, features, scope, actor.user, original, query, caller, replayAfterErasure)
		privacyRequest.Password = primitive.Secret{}
		if recovered, err := owner.RequestKeyed(ctx, privacyRequest, admin); err != nil || !reflect.DeepEqual(recovered, admitted) {
			t.Fatal("durable phone output disposal changed the original held administrative receipt", err)
		}
		assertRecovery()
		// The witness releases the original hold, places another, then releases it.
		assertReferencePendingStatusAtHoldVersion(t, ctx, owner, admitted, admin, false, admitted.UserAnonymize.LegalHoldVersion+3, "")
		proveReferencePhoneResetRequestOutputSweep(t, ctx, f, features, scope, query, caller)
		select {
		case <-messages:
			t.Fatal("durable phone output disposal or recovery emitted another delivery")
		default:
		}
		return
	}
	observe := func() (string, string, bool, bool) {
		t.Helper()
		var retained, output string
		var generated, marked bool
		if err := f.pool.Raw().QueryRow(ctx, referencePhoneResetCompletionOutputCustodySQL,
			string(scope.TenantID), command, string(scope.UserID), string(actor.user), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).
			Scan(&retained, &output, &generated, &marked); err != nil || len(retained) != 64 || len(output) != 64 {
			t.Fatal("observe original phone output and retained native custody", err)
		}
		return retained, output, generated, marked
	}
	before, outputBefore, generated, marked := observe()
	if !generated || marked {
		t.Fatal("genuine phone completion lost its original generated output before dispatch")
	}
	pendingBefore := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertReferencePendingStatus(t, ctx, owner, admitted, admin, true, "")
	for range 2 {
		got, err := sweep(ctx, scope, "", 1)
		if err != nil || got != (reference.UserAnonymizationPasswordResetCompletionOutputSweepResult{Held: true}) {
			t.Fatal("live hold did not inhibit phone output dispatch before cursor progress", err)
		}
		retained, output, generated, marked := observe()
		if retained != before || output != outputBefore || !generated || marked || observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pendingBefore {
			t.Fatal("held phone output dispatch changed output, retained custody or original pending admission")
		}
		assertRecovery()
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the real disposable phone target's current hold", err)
	}
	pendingReleased := pendingBefore
	pendingReleased.holdVersion++
	want := reference.UserAnonymizationPasswordResetCompletionOutputSweepResult{Disposed: 1, NextAfter: original.CommandID}
	for range 2 {
		got, err := sweep(ctx, scope, "", 1)
		if err != nil || got != want {
			t.Fatal("phone output disposition or retry lost its exact original command cursor", err)
		}
		retained, output, generated, marked := observe()
		if retained != before || output == outputBefore || generated || !marked || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pendingReleased {
			t.Fatal("phone output disposal changed native effects, unrelated preparation or pending admission")
		}
		assertRecovery()
		assertReferencePendingStatus(t, ctx, owner, admitted, admin, false, "")
	}
	if exhausted, err := sweep(ctx, scope, original.CommandID, 1); err != nil || exhausted != (reference.UserAnonymizationPasswordResetCompletionOutputSweepResult{}) {
		t.Fatal("phone output cursor did not drain without repeating work", err)
	}
	replayAfterErasure(t)
	assertRecovery()
	privacyRequest.Password = primitive.Secret{}
	if recovered, err := owner.RequestKeyed(ctx, privacyRequest, admin); err != nil || !reflect.DeepEqual(recovered, admitted) {
		t.Fatal("phone output disposal changed the original held administrative receipt", err)
	}
	retained, output, generated, marked := observe()
	if retained != before || output == outputBefore || generated || !marked || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pendingReleased {
		t.Fatal("phone cursor exhaustion or recovery regenerated output, changed effects or acknowledged cleanup")
	}
	assertReferencePendingStatus(t, ctx, owner, admitted, admin, false, "")
	proveReferencePhoneResetRequestOutputSweep(t, ctx, f, features, scope, query, caller)
	select {
	case <-messages:
		t.Fatal("phone output disposal or recovery emitted another delivery")
	default:
	}
}

// The disposable Reference graph is tenant-scoped. Preserve every other
// retained command, including EMAIL/OTP/SCIM preparations when selected, and
// existing OTP/material records; only this phone command's output pair and
// exact disposition marker may change. Hash in PostgreSQL so original proof,
// verifier, factor and ciphertext bytes never leave the database.
const referencePhoneResetCompletionOutputCustodySQL = `SELECT
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_reset_output_erased_cascade_id','password_reset_output_erased_generation'],
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id=$2),
 'kernel_replacement',(SELECT to_jsonb(r) FROM identity.credential_replacements r WHERE r.tenant_id=$1 AND r.command_key=$2),
 'native_replacement',(SELECT to_jsonb(r) FROM identity_password.replacements r WHERE r.tenant_id=$1 AND r.command_id=$2),
 'material',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.user_id,p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1),
 'references',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.user_id,p.credential_id) FROM identity.credential_references p WHERE p.tenant_id=$1 AND p.user_id IN($3,$4)),
 'proofs',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.capability_id) FROM public.capability_identity_one_use p WHERE p.tenant_id=$1 AND p.subject_id=$3),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY to_jsonb(s)::text) FROM session_store.sessions s WHERE s.tenant_id=$1 AND s.user_id=$3),
 'reset_effect',(SELECT to_jsonb(s) FROM session_store.password_resets s WHERE s.tenant_id=$1 AND s.command_id=$2),
 'browser',(SELECT to_jsonb(p) FROM session_store.preauth_transactions p WHERE p.tenant_id=$1 AND p.command_id=$2),
 'otp',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.challenge_id) FROM otp_store.challenges o WHERE o.tenant_id=$1),
 'phone',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.identifier_id) FROM identity.identifiers p WHERE p.tenant_id=$1 AND p.user_id=$3 AND p.kind='phone'),
 'totp',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.factor_id) FROM identity_mfa.totp_factors f WHERE f.tenant_id=$1 AND f.user_id IN($3,$4)),
 'factor_authority',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.user_id) FROM identity_mfa.factor_authorities f WHERE f.tenant_id=$1 AND f.user_id IN($3,$4)),
 'risk',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.record_id) FROM risk_store.issued_evidence r WHERE r.tenant_id=$1 AND r.user_id=$3),
 'other_commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id<>$2),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.effect_id) FROM identity.delivery_intents d WHERE d.tenant_id=$1),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a WHERE a.tenant_id=$1 AND a.command_id=$2),
 'audit_records',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id WHERE b.tenant_id=$1 AND b.command_id=$2),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e WHERE e.tenant_id=$1 AND e.command_id=$2)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation)::text,'UTF8')),'hex'),
 j.preparation_ciphertext IS NOT NULL AND j.preparation_ciphertext_generation=j.preparation_started_generation,
 COALESCE(j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL
 AND j.password_reset_output_erased_cascade_id=$5 AND j.password_reset_output_erased_generation=$6::text::numeric,false)
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.phone.password-reset-complete' AND j.command_id=$2`
