//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
)

type referenceAnonymousCaptchaJourney struct {
	verifies      atomic.Int32
	originalFlow  atomic.Value
	providerCalls func() int32
}

type referenceAnonymousCaptchaPolicy struct{ referenceAnonymousPolicy }

func (p referenceAnonymousCaptchaPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action != "identity.risk.captcha-issue" {
		return p.referenceAnonymousPolicy.Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	operation, _ := r.Attributes["identity.captcha.operation"].String()
	kind, _ := r.Attributes["identity.captcha.flow-kind"].String()
	flow, _ := r.Attributes["identity.captcha.pre-auth"].String()
	challenge, _ := r.Attributes["identity.captcha.challenge"].String()
	request, _ := r.Attributes["identity.captcha.request"].String()
	sessionID, sessionPresent := r.Attributes["identity.captcha.session"].String()
	actor, actorPresent := r.Attributes["identity.captcha.actor"].String()
	digest, digestErr := base64.RawURLEncoding.Strict().DecodeString(request)
	_, flowErr := identity.ParsePreAuthTransactionID(flow)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" &&
		r.Resource.Type == "identity.anonymous-flow" && string(r.Resource.ID) == flow && challenge == flow &&
		operation == "identity.anonymous.signin" && kind == string(risk.FlowPreAuth) && flowErr == nil &&
		digestErr == nil && len(digest) == 32 && sessionPresent && sessionID == "" && actorPresent && actor == "" {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func TestReferencePostgresAnonymousSigninCaptchaHTTPS(t *testing.T) {
	proveReferenceAnonymousHTTPSelected(t, false, false, false, &referenceAnonymousCaptchaJourney{})
}

func (j *referenceAnonymousCaptchaJourney) configure(t *testing.T) reference.AnonymousSigninCaptchaConfiguration {
	t.Helper()
	fixture := reference.StoreConfiguration{PasswordSignup: &reference.PasswordSignupConfiguration{}}
	j.providerCalls = selectReferenceSignupCaptcha(t, &fixture, &j.verifies, "hcaptcha")
	profile := *fixture.PasswordSignup.Captcha
	profile.Schema = "anonymous_signin_captcha"
	verify := profile.Issuer.Verify
	profile.Issuer.Verify = func(ctx context.Context, request risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		flow, err := request.Flow.Bindings()
		_, flowErr := identity.ParsePreAuthTransactionID(flow.AnonymousFlow)
		if err != nil || flowErr != nil || flow.Kind != risk.FlowPreAuth || flow.Operation != "identity.anonymous.signin" || flow.Tenant != otpTenant ||
			flow.PreAuthTransaction != flow.AnonymousFlow || flow.ChallengeID != flow.AnonymousFlow || flow.Subject != "" || flow.Session != "" || flow.Actor != "" {
			t.Error("selected anonymous provider call lost its original browser-flow binding")
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		original, _ := j.originalFlow.Load().(string)
		if original == "" || original != flow.AnonymousFlow {
			t.Error("selected anonymous provider call replaced the original browser flow")
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		return verify(ctx, request)
	}
	return reference.AnonymousSigninCaptchaConfiguration(profile)
}

func (j *referenceAnonymousCaptchaJourney) check(t *testing.T, ctx context.Context, f liveStores, want int32) {
	t.Helper()
	flow, _ := j.originalFlow.Load().(string)
	var issued, finalized int32
	err := f.pool.Raw().QueryRow(ctx, `SELECT count(*), count(*) FILTER (
 WHERE e.tenant_id=$1 AND e.anonymous_flow_id=$2 AND e.user_id=''
 AND e.state='finalized' AND e.consumer_purpose='identity.anonymous.signin'
 AND e.reserved_at>=e.issued_at AND e.terminal_at>=e.reserved_at AND e.terminal_at<e.expires_at
 AND EXISTS (SELECT 1 FROM anonymous_store.subjects a
  WHERE a.tenant_id=e.tenant_id AND a.creation_command_id=e.consumer_command_id
  AND a.creation_purpose=e.consumer_purpose))
FROM anonymous_signin_captcha.captcha_issued_evidence e`, otpTenant, flow).Scan(&issued, &finalized)
	if err != nil || issued != want || finalized != want || j.verifies.Load() != want || j.providerCalls == nil || j.providerCalls() != want {
		t.Fatal("selected anonymous verification or exact retry changed native evidence or provider call count", err)
	}
}
