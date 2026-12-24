//go:build integration

package reference_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
)

type referenceMagicLinkCaptchaJourney struct {
	verifies      atomic.Int32
	providerCalls func() int32
}

type referenceMagicLinkCaptchaPolicy struct{ referenceRegistrationPolicy }

func (p referenceMagicLinkCaptchaPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action != "identity.risk.captcha-issue" {
		return p.referenceRegistrationPolicy.Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	operation, _ := r.Attributes["identity.captcha.operation"].String()
	flow, _ := r.Attributes["identity.captcha.pre-auth"].String()
	challenge, _ := r.Attributes["identity.captcha.challenge"].String()
	_, err := identity.ParsePreAuthTransactionID(flow)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" &&
		r.Resource.Type == "identity.anonymous-flow" && string(r.Resource.ID) == flow && challenge == flow && operation == "identity.magic-link.request" && err == nil {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func TestReferencePostgresMagicLinkCaptchaHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, magicLinkCaptcha: &referenceMagicLinkCaptchaJourney{}}, false, true)
}

func (j *referenceMagicLinkCaptchaJourney) configure(t *testing.T) reference.MagicLinkRequestCaptchaConfiguration {
	t.Helper()
	fixture := reference.StoreConfiguration{PasswordSignup: &reference.PasswordSignupConfiguration{}}
	j.providerCalls = selectReferenceSignupCaptcha(t, &fixture, &j.verifies, "hcaptcha")
	profile := *fixture.PasswordSignup.Captcha
	profile.Schema = "magic_link_captcha"
	verify := profile.Issuer.Verify
	profile.Issuer.Verify = func(ctx context.Context, request risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		flow, err := request.Flow.Bindings()
		if err != nil || flow.Kind != risk.FlowPreAuth || flow.Operation != "identity.magic-link.request" || flow.Tenant != otpTenant ||
			flow.AnonymousFlow == "" || flow.PreAuthTransaction != flow.AnonymousFlow || flow.ChallengeID != flow.AnonymousFlow || flow.Subject != "" || flow.Session != "" || flow.Actor != "" {
			t.Error("selected Magic-link provider call lost its original browser-flow binding")
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		switch string(request.Token) {
		case referenceMagicLinkOutageCaptchaToken:
			// A provider outage: no provider fact at all.
			return risk.CaptchaObservation{}, context.DeadlineExceeded
		case referenceMagicLinkAbsentCaptchaToken:
			// A distinct client response the loopback provider solves; replay
			// protection still keys on the client's own response.
			request.Token = []byte(referenceFreshCaptchaToken)
		}
		return verify(ctx, request)
	}
	return reference.MagicLinkRequestCaptchaConfiguration(profile)
}

const (
	// The loopback provider rejects this response.
	referenceMagicLinkRejectedCaptchaToken = referenceRejectedCaptchaToken
	referenceMagicLinkOutageCaptchaToken   = "magic-link-journey-provider-outage"
	referenceMagicLinkAbsentCaptchaToken   = "magic-link-journey-absent-recipient"
)

// check requires want finalized evidence records and calls provider requests:
// a rejected attempt reaches the provider but finalizes no evidence.
func (j *referenceMagicLinkCaptchaJourney) check(t *testing.T, ctx context.Context, f liveStores, want, calls int32) {
	t.Helper()
	var evidence int32
	err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM magic_link_captcha.captcha_issued_evidence
WHERE state='finalized' AND consumer_purpose='identity.magic-link.request' AND terminal_at<expires_at`).Scan(&evidence)
	if err != nil || evidence != want || j.verifies.Load() != calls || j.providerCalls() != calls {
		t.Fatal("selected Magic-link verification or exact retry changed native evidence or provider call count", err)
	}
}
