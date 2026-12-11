//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"reflect"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestReferencePostgresUserAnonymizationSignupDelivery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeQueuedSignupDelivery: true,
	}, true)
}

func configureReferenceSignupDeliveryAnonymization(c *reference.StoreConfiguration) {
	configureReferenceQueuedDeliveryAnonymization(c)
	c.UserAnonymization.QueuedDelivery.EnableSignup = true
}

func proveReferenceUserAnonymizationSignupDelivery(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, policy *referenceUserAnonymizationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	// Finish the administrator's ordinary registration and TOTP login before
	// creating the target; its original verification message must stay queued.
	actorCookies, actorWire := referenceImpersonationAdminPrepared(t, ctx, &transport, base, origin, features, workers, messages, "signup-erasure-admin", nil)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorWire)
	csrf, err := session.ParseCSRFToken(actorWire)
	if err != nil || len(actorCookies) != 1 {
		t.Fatal("original authenticated administrator session unavailable", err)
	}
	admin := reference.AdminUserAnonymizeSession{Cookie: auth.NewBearerCredential(actorCookies[0].Value), CSRF: csrf}
	secret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, c.HTTPPreAuth.Lifetime)
	if err != nil {
		t.Fatal(err)
	}
	preauth, err := features.SignupPreAuth()
	if err != nil {
		t.Fatal(err)
	}
	flowCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := preauth.Prepare(ctx, session.PreAuthPrepareInput{CommandID: flowCommand, TenantID: otpTenant, CorrelationID: string(flowCommand), Remember: remember})
	if err != nil {
		t.Fatal("prepare the original native signup flow", err)
	}
	issued, err := preauth.Issue(ctx, prepared)
	if err != nil || issued.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("issue the original native signup flow", err)
	}
	flow, err := issued.Flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	flowToken, err := issued.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	signupKey, err := identity.NewIdempotencyKey([]byte("reference-queued-signup-erasure"))
	if err != nil {
		t.Fatal(err)
	}
	signup, err := features.PasswordSignup()
	if err != nil {
		t.Fatal(err)
	}
	created, err := signup.Signup(ctx, password.SignupRequest{
		TenantID: otpTenant, PreAuthID: flow.Binding.ID, Cookie: auth.NewBearerCredential(flowToken),
		Email: "queued-signup-erasure@example.invalid", Password: secret, RememberPolicy: remember,
		Origin: origin, CallbackURL: origin + "/confirm", Network: "127.0.0.1", Device: "reference-queued-signup",
		IdempotencyKey: signupKey,
		Caller: authorization.DecisionContext{PolicyRevision: 9, CorrelationID: "reference-queued-signup", Request: authorization.Request{
			Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"},
			Action: "identity.password.signup", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.signup"},
		}},
	})
	if err != nil || created.Validate() != nil || created.Outcome != identity.CommitOutcomeCommitted || !created.VerificationRequired || created.SubjectID != "" || created.SessionID != "" {
		t.Fatal("native signup did not retain the neutral verification-required acknowledgement", err)
	}
	originalSignup, _, err := created.Recovery.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	signupCommandKey, err := base64.RawURLEncoding.Strict().DecodeString(string(originalSignup.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var target identity.UserID
	var effect string
	var originalQueued bool
	deployment := c.Delivery.Enqueue.Custody.Deployment
	if err := f.pool.Raw().QueryRow(ctx, `SELECT r.user_id,d.effect_id,
 u.status='active' AND u.privacy_disposition='idle' AND NOT u.legal_hold
 AND NOT i.verified AND i.verification_state=$5 AND NOT r.accepted_only
 AND d.state='planned' AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL
 AND d.payload_erased_at IS NULL AND identity.delivery_binding_user(d.binding_aad) IS NULL
 FROM identity.registration_bindings r
 JOIN identity.users u USING(tenant_id,user_id)
 JOIN identity.identifiers i ON i.tenant_id=r.tenant_id AND i.user_id=r.user_id AND i.identifier_id=r.identifier_id
 JOIN identity.delivery_intents d ON d.deployment=$1 AND d.tenant_id=r.tenant_id AND d.command_purpose=r.purpose
 AND d.command_id=r.command_id AND d.effect_index=0
 WHERE r.tenant_id=$2 AND r.purpose=$3 AND r.command_id=$4`, deployment, otpTenant,
		"identity.password.signup", signupCommandKey, int16(identity.VerificationPending)).Scan(&target, &effect, &originalQueued); err != nil || !originalQueued || target == "" || target == actor.user {
		t.Fatal("original registration did not own a distinct unverified target and queued anonymous verification payload", err)
	}
	policy.admin, policy.target = actor.user, target
	owner, err := features.UserAnonymization()
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := owner.Prepare(ctx, reference.AdminUserAnonymizeIntent{CommandID: intentID, TenantID: otpTenant,
		TargetID: target, Reason: "retention-expired", CorrelationID: string(intentID)}, admin)
	spec, ok := command.UserAnonymize()
	if err != nil || !ok || spec.Binding.ActorID != identity.ActorID(actor.user) || spec.Binding.UserID != target {
		t.Fatal("trusted administrator could not prepare the genuine unverified signup target", err)
	}
	privacyKey, err := identity.NewIdempotencyKey([]byte("reference-signup-privacy-admission"))
	if err != nil {
		t.Fatal(err)
	}
	request := reference.AdminUserAnonymizeKeyRequest{IdempotencyKey: privacyKey, TenantID: otpTenant,
		TargetID: target, Reason: "retention-expired", Password: secret, Network: "127.0.0.1", Device: "reference-signup-privacy"}
	admitted, err := owner.RequestKeyed(ctx, request, admin)
	if err != nil || admitted.Outcome != identity.CommitOutcomeCommitted || admitted.Binding.ActorID != identity.ActorID(actor.user) ||
		admitted.Binding.UserID != target || admitted.UserAnonymize == nil || admitted.UserAnonymize.LegalHold || admitted.UserAnonymize.Status != identity.RevocationPending {
		t.Fatal("trusted keyed privacy admission did not fence the original unverified target", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	admissionKey, err := base64.RawURLEncoding.Strict().DecodeString(string(admitted.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	retainedEvidence := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(
 (SELECT to_jsonb(r)::text FROM identity.registration_bindings r WHERE tenant_id=$1 AND purpose='identity.password.signup' AND command_id=$2) ||
 (SELECT to_jsonb(c)::text FROM identity.commands c WHERE tenant_id=$1 AND purpose='identity.password.signup' AND command_id=$2) ||
 (SELECT to_jsonb(c)::text FROM identity.commands c WHERE tenant_id=$1 AND purpose=$3 AND command_id=$4) ||
 (SELECT to_jsonb(u)::text FROM identity.users u WHERE tenant_id=$1 AND user_id=$5) ||
 (SELECT to_jsonb(c)::text FROM identity.user_anonymize_cascades c WHERE tenant_id=$1 AND cascade_id=$6 AND generation=$7) ||
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY ordinal)::text FROM identity.user_anonymize_consumers c WHERE tenant_id=$1 AND cascade_id=$6 AND generation=$7) ||
 (SELECT jsonb_agg(to_jsonb(i) ORDER BY identifier_id)::text FROM identity.identifiers i WHERE tenant_id=$1 AND user_id=$5) ||
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.record_id)::text FROM audit.identity_command_bindings b
  JOIN audit.records a ON a.record_id=b.event_id WHERE b.tenant_id=$1 AND b.command_id IN ($2,$4)) ||
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id)::text FROM public.identity_outbox_bindings b
  JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$1 AND b.command_id IN ($2,$4)) ||
 COALESCE((SELECT jsonb_agg(to_jsonb(v) ORDER BY command_id)::text FROM identity.email_verifications v WHERE tenant_id=$1 AND user_id=$5),''))`,
			otpTenant, signupCommandKey, identity.UserAnonymizeOperation, admissionKey, string(target), string(scope.CascadeID), int64(scope.Generation)).Scan(&digest); err != nil {
			t.Fatal("read original signup, pending verification and privacy admission evidence", err)
		}
		return digest
	}
	originalEvidence := retainedEvidence()
	worker, err := features.UserAnonymizationQueuedDelivery()
	if err != nil {
		t.Fatal("selected Reference signup delivery erasure unavailable", err)
	}
	erased, err := worker.EraseQueuedSignup(ctx, scope)
	if err != nil || erased != (deliverypg.UserAnonymizePayloadResult{Erased: 1}) {
		t.Fatal("Reference did not retire exactly the original native signup payload", err)
	}
	var retired, pending, neverProcessed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='cancelled' AND ciphertext IS NULL AND envelope_key_id IS NULL AND payload_erased_at IS NOT NULL AND status_version=2
  FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3),
 EXISTS(SELECT 1 FROM identity.users u JOIN identity.user_anonymize_cascades c USING(tenant_id,user_id)
  WHERE u.tenant_id=$2 AND u.user_id=$4 AND u.status='suspended' AND u.privacy_disposition='anonymization-pending'
  AND c.cascade_id=$5 AND c.generation=$6 AND c.state='pending'),
 NOT EXISTS(SELECT 1 FROM identity.delivery_processing WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3)`,
		deployment, otpTenant, effect, string(target), string(scope.CascadeID), int64(scope.Generation)).Scan(&retired, &pending, &neverProcessed); err != nil || !retired || !pending || !neverProcessed {
		t.Fatal("signup cleanup retained payload custody, processed verification or completed the account admission", err)
	}
	readRetiredEffects := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(to_jsonb(d)::text ||
 COALESCE((SELECT jsonb_agg(to_jsonb(a) ORDER BY record_id)::text FROM audit.records a),''))
 FROM identity.delivery_intents d WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3`, deployment, otpTenant, effect).Scan(&digest); err != nil {
			t.Fatal("observe retired signup payload and its protected audit", err)
		}
		return digest
	}
	beforeRetry := readRetiredEffects()
	reopened, err := features.UserAnonymizationQueuedDelivery()
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := reopened.EraseQueuedSignup(ctx, scope); err != nil || retry != (deliverypg.UserAnonymizePayloadResult{}) || readRetiredEffects() != beforeRetry {
		t.Fatal("Reference signup cleanup retry changed retired custody or duplicated audit", err)
	}
	request.Password = primitive.Secret{}
	recovered, err := owner.RequestKeyed(ctx, request, admin)
	if err != nil || !reflect.DeepEqual(recovered, admitted) || retainedEvidence() != originalEvidence {
		t.Fatal("signup cleanup rewrote original signup evidence or acknowledged the pending privacy admission", err)
	}
	select {
	case <-messages:
		t.Fatal("the target's unprocessed verification was delivered during signup erasure")
	default:
	}
}
