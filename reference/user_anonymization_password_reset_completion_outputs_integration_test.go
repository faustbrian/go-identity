//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestReferencePostgresUserAnonymizationPasswordResetCompletionOutputs(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordResetCompletionOutputs: true, anonymizePendingStatus: true,
	}, true)
}

// Every account, proof, password replacement, session and pending cascade comes
// from its real public owner. Only provider IO and the bounded mail transport
// use the graph's existing fixtures; no pending admission is manufactured here.
func proveReferenceUserAnonymizationPasswordResetCompletionOutputs(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, policy *referenceUserAnonymizationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	actorCookies, actorWire := referenceImpersonationAdminPrepared(t, ctx, &transport, base, origin, features, workers, messages, "reset-output-admin", nil)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorWire)
	csrf, err := session.ParseCSRFToken(actorWire)
	if err != nil || len(actorCookies) != 1 {
		t.Fatal("original authenticated administrator session unavailable")
	}
	admin := reference.AdminUserAnonymizeSession{Cookie: auth.NewBearerCredential(actorCookies[0].Value), CSRF: csrf}
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "reset-output-target")
	if target.user == "" || target.user == actor.user {
		t.Fatal("reset output erasure requires a distinct genuinely registered target")
	}
	reset, err := features.PasswordReset()
	if err != nil {
		t.Fatal("selected native email reset owner unavailable", err)
	}
	requestCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	requestKey, err := identity.NewIdempotencyKey([]byte("reference-reset-completion-output-origin"))
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: string(requestCommand), Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"},
		Action: "identity.password.reset-request", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.reset-request"},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	request := password.ResetRequestRequest{TenantID: otpTenant, CommandID: requestCommand, Identifier: identifier.Input("reset-output-target@example.invalid"),
		CallbackURL: origin + "/reset", IdempotencyKey: requestKey, Caller: caller, Origin: origin, Network: "127.0.0.1", Device: "reference-reset-completion-output"}
	accepted, err := reset.ResetRequest(ctx, request)
	if err != nil || accepted.Validate() != nil || !accepted.Accepted || accepted.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native reset request did not commit its original acknowledgement", err)
	}
	if replayed, err := reset.ResetRequest(ctx, request); err != nil || replayed != accepted {
		t.Fatal("native reset request did not retain its original acknowledgement", err)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("native reset delivery failed", err)
	}
	var link string
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("native reset request did not deliver the target's proof")
	}
	delivered, err := url.Parse(link)
	if err != nil || delivered.Scheme != "https" || delivered.Host != mustResetHost(t, origin) || delivered.Path != "/password/reset" || delivered.Query().Get("token") == "" {
		t.Fatal("native reset proof lost its selected delivery scope")
	}
	proof, err := capability.ParseProof(delivered.Query().Get("token"), capability.DefaultLimits())
	if err != nil {
		t.Fatal("native delivered reset proof malformed")
	}
	defer proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	const replacementPassword = "synthetic-reference-new-password"
	replacement, err := primitive.NewSecret([]byte(replacementPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Destroy()
	completionCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.password.reset-complete"
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)}
	caller.CorrelationID = string(completionCommand)
	complete := password.ResetCompleteRequest{TenantID: otpTenant, CommandID: completionCommand, Token: proof, NewPassword: replacement,
		Caller: caller, Origin: origin, Network: request.Network, Device: request.Device}
	original, err := reset.ResetComplete(ctx, complete)
	if err != nil || original.Validate() != nil || original.Outcome != identity.CommitOutcomeCommitted || original.CommandID != completionCommand || original.CredentialVersion != 2 || !original.SessionsRevoked {
		t.Fatal("native reset completion did not commit the original target's replacement", err)
	}
	if replayed, err := reset.ResetComplete(ctx, complete); err != nil || replayed != original {
		t.Fatal("native reset completion did not retain its original receipt before erasure", err)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var record string
	var realEffects bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT r.credential_id,
 (SELECT count(*)=1 FROM session_store.password_resets s WHERE s.tenant_id=r.tenant_id AND s.command_id=r.command_id AND s.user_id=r.user_id)
 AND NOT EXISTS(SELECT 1 FROM session_store.sessions s WHERE s.tenant_id=r.tenant_id AND s.user_id=r.user_id AND s.state='active')
 AND (SELECT count(*)=1 AND bool_and(uses=1) FROM public.capability_identity_one_use p
  WHERE p.tenant_id=r.tenant_id AND p.subject_id=r.user_id AND p.purpose='identity.password.reset-complete' AND p.origin_command_id=$4)
 AND EXISTS(SELECT 1 FROM identity_mfa.factor_authorities m WHERE m.tenant_id=r.tenant_id AND m.user_id=r.user_id AND m.active_factors=0)
 FROM identity_password.replacements r WHERE r.tenant_id=$1 AND r.command_id=$2 AND r.user_id=$3 AND r.purpose='identity.password.reset-complete'`,
		otpTenant, command, string(target.user), string(accepted.CommandID)).Scan(&record, &realEffects); err != nil || !realEffects || record == "" {
		t.Fatal("native completion lacks original one-use, session or no-MFA target custody", err)
	}
	query := identity.RecoveryQuery{CommandID: original.CommandID, TenantID: otpTenant, UserID: target.user,
		ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: caller.Request.Subject.Kind, OperationID: "identity.password.reset-complete", RecordID: record}
	assertRecovery := func() {
		t.Helper()
		if recovered, err := reset.RecoverResetComplete(ctx, query, caller); err != nil || recovered != original {
			t.Fatal("authorized proof-free native reset recovery lost its exact original receipt", err)
		}
	}
	assertRecovery()
	// Restore a real current target login before administrative suspension. The
	// reset's revoked predecessor stays revoked and no session row is fabricated.
	loggedIn, token := referencePasswordLogin(t, ctx, f, &transport, base, origin, target.cookies, c.PasswordSignin.Native, replacementPassword, string(request.Identifier))
	if !loggedIn.SignedIn || loggedIn.SessionID == target.sessionID {
		t.Fatal("native reset replacement did not establish a fresh usable target login")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	if current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential}); err != nil || !current.Authenticated {
		t.Fatal("replacement-password login did not retain current native session authority", err)
	}
	policy.admin, policy.target = actor.user, target.user
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold AND status='active' AND privacy_disposition='idle'`, otpTenant, string(target.user)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("place the independent lawful hold on the real disposable target", err)
	}
	owner, err := features.UserAnonymization()
	if err != nil {
		t.Fatal(err)
	}
	adminPassword, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer adminPassword.Destroy()
	privacyKey, err := identity.NewIdempotencyKey([]byte("reference-reset-output-held-admission"))
	if err != nil {
		t.Fatal(err)
	}
	privacyRequest := reference.AdminUserAnonymizeKeyRequest{IdempotencyKey: privacyKey, TenantID: otpTenant, TargetID: target.user,
		Reason: "retention-expired", Password: adminPassword, Network: "127.0.0.1", Device: "reference-reset-output-admission"}
	admitted, err := owner.RequestKeyed(ctx, privacyRequest, admin)
	if err != nil || admitted.Outcome != identity.CommitOutcomeCommitted || admitted.Binding.ActorID != identity.ActorID(actor.user) || admitted.Binding.UserID != target.user ||
		admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold || admitted.UserAnonymize.Status != identity.RevocationPending {
		t.Fatal("real administrative admission did not retain the target's original held pending marker", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	worker, err := features.UserAnonymizationPasswordResetCompletionOutputs()
	if err != nil {
		t.Fatal("selected Reference reset completion output worker unavailable", err)
	}
	if other, err := features.UserAnonymizationPasswordChangeOutputs(); other != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("selecting reset outputs also enabled password-change output dispatch")
	}
	if other, err := features.UserAnonymizationPasswordChangeInputs(); other != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("selecting reset outputs also enabled password-change input dispatch")
	}
	if other, err := features.UserAnonymizationSignupOutput(); other != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("selecting reset outputs also enabled signup output erasure")
	}
	if other, err := features.UserAnonymizationPasswordMaterial(); other != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("selecting reset outputs also enabled current password material erasure")
	}
	observe := func() (string, string, bool, bool) {
		t.Helper()
		var retained, output string
		var generated, marked bool
		if err := f.pool.Raw().QueryRow(ctx, referenceResetCompletionOutputCustodySQL,
			otpTenant, command, string(target.user), string(actor.user), string(accepted.CommandID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).
			Scan(&retained, &output, &generated, &marked); err != nil {
			t.Fatal("observe original reset output and retained native custody", err)
		}
		return retained, output, generated, marked
	}
	before, outputBefore, generated, marked := observe()
	if !generated || marked {
		t.Fatal("genuine native reset did not retain its original generated output before dispatch")
	}
	pendingBefore := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertReferencePendingStatus(t, ctx, owner, admitted, admin, true, "")
	for range 2 {
		got, err := worker.Sweep(ctx, scope, "", 1)
		if err != nil || got != (reference.UserAnonymizationPasswordResetCompletionOutputSweepResult{Held: true}) {
			t.Fatal("held native reset output sweep advanced progress or changed custody", err)
		}
		retained, output, generated, marked := observe()
		if retained != before || output != outputBefore || !generated || marked || observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pendingBefore {
			t.Fatal("held reset output dispatch changed original output or pending admission")
		}
		assertRecovery()
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, otpTenant, string(target.user)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the real disposable target's current hold", err)
	}
	pendingReleased := pendingBefore
	pendingReleased.holdVersion++
	want := reference.UserAnonymizationPasswordResetCompletionOutputSweepResult{Disposed: 1, NextAfter: original.CommandID}
	for range 2 {
		got, err := worker.Sweep(ctx, scope, "", 1)
		if err != nil || got != want {
			t.Fatal("exact Reference reset output page or retry did not retain its original cursor and disposition", err)
		}
		retained, output, generated, marked := observe()
		if retained != before || output == outputBefore || generated || !marked || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pendingReleased {
			t.Fatal("reset output disposal changed native receipt, proof, verifier, session effects or pending admission")
		}
		assertRecovery()
		assertReferencePendingStatus(t, ctx, owner, admitted, admin, false, "")
	}
	if exhausted, err := worker.Sweep(ctx, scope, original.CommandID, 1); err != nil || exhausted != (reference.UserAnonymizationPasswordResetCompletionOutputSweepResult{}) {
		t.Fatal("exact native reset output cursor did not drain without repeating work", err)
	}
	retried, err := reset.ResetComplete(ctx, complete)
	if !errors.As(err, new(identity.UnavailableError)) || retried.CommandID != original.CommandID || retried.Outcome != identity.CommitOutcomeUnknown || retried.CredentialVersion != 0 || retried.SessionsRevoked {
		t.Fatal("disposed reset output regenerated or fabricated a successful initiating retry")
	}
	assertRecovery()
	privacyRequest.Password = primitive.Secret{}
	if recovered, err := owner.RequestKeyed(ctx, privacyRequest, admin); err != nil || !reflect.DeepEqual(recovered, admitted) {
		t.Fatal("reset output disposal changed the original held administrative receipt", err)
	}
	retained, output, generated, marked := observe()
	if retained != before || output == outputBefore || generated || !marked || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pendingReleased {
		t.Fatal("cursor exhaustion or recovery changed retained native reset custody")
	}
	select {
	case <-messages:
		t.Fatal("reset output disposal or recovery emitted another delivery")
	default:
	}
}

// Hash on the database side: original proof, verifier, ciphertext and receipt
// bytes are never returned or printed. Only the exact output pair may change.
const referenceResetCompletionOutputCustodySQL = `SELECT
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_reset_output_erased_cascade_id','password_reset_output_erased_generation'],
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id=$2),
 'origin',(SELECT to_jsonb(c) FROM identity.commands c WHERE c.tenant_id=$1 AND c.purpose='identity.password.reset-request' AND c.command_id=decode(translate($5,'-_','+/')||'==','base64')),
 'kernel_replacement',(SELECT to_jsonb(r) FROM identity.credential_replacements r WHERE r.tenant_id=$1 AND r.command_key=$2),
 'native_replacement',(SELECT to_jsonb(r) FROM identity_password.replacements r WHERE r.tenant_id=$1 AND r.command_id=$2),
 'proof',(SELECT jsonb_agg(to_jsonb(p) ORDER BY capability_id) FROM public.capability_identity_one_use p WHERE p.tenant_id=$1 AND p.subject_id=$3 AND p.origin_command_id=$5),
 'material',(SELECT jsonb_agg(to_jsonb(p) ORDER BY user_id,credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1 AND p.user_id IN($3,$4)),
 'references',(SELECT jsonb_agg(to_jsonb(p) ORDER BY user_id,credential_id) FROM identity.credential_references p WHERE p.tenant_id=$1 AND p.user_id IN($3,$4)),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY to_jsonb(s)::text) FROM session_store.sessions s WHERE s.tenant_id=$1 AND s.user_id=$3),
 'reset_effect',(SELECT to_jsonb(s) FROM session_store.password_resets s WHERE s.tenant_id=$1 AND s.command_id=$2),
 'other_outputs',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id<>$2
  AND c.purpose IN('identity.password.signup','identity.password.change','identity.phone.password-reset-complete')),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a WHERE a.tenant_id=$1 AND a.command_id=$2),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e WHERE e.tenant_id=$1 AND e.command_id=$2)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation)::text,'UTF8')),'hex'),
 j.preparation_ciphertext IS NOT NULL AND j.preparation_ciphertext_generation=j.preparation_started_generation,
 COALESCE(j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL
 AND j.password_reset_output_erased_cascade_id=$6 AND j.password_reset_output_erased_generation=$7::text::numeric,false)
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.password.reset-complete' AND j.command_id=$2`
