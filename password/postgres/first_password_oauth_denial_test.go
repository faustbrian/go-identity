package passwordpostgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	clock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Keyed OAuth first-password preparation denies a foreign caller definitely
// before native IO.
func TestKeyedOAuthFirstPasswordPreparationDeniesForeignCaller(t *testing.T) {
	s, r := keyedOAuthFirstPasswordFixture(t)
	r.Caller.Request.Subject.ID = "foreign"
	p := &keyedOAuthFirstPasswordPhase{oauthFirstPasswordPhase: &oauthFirstPasswordPhase{service: s.native.read()}, service: s, request: func() KeyedOAuthFirstPasswordRequest { return r }}
	k := kernel.RequestKeyPreparationBinding{Scope: kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.password.set"}, Admission: kernel.RequestKeyAdmission{CommandID: "AwMDAwMDAwMDAwMDAwMDAw"}, Feature: kernel.OAuthFirstPasswordRegistration()}
	if wire, err := p.PrepareRequestKey(t.Context(), k, identity.RequestIntent{}); err != (identity.ProofDeniedError{}) || wire != nil {
		t.Fatal("foreign caller was not a definite proof denial", err)
	}
}

// The keyed original admission reports a genuine mismatch or policy Deny as
// ProofDeniedError and an outage as unavailable, while the shared unkeyed
// admission keeps ForbiddenError for every denial.
func TestOAuthFirstPasswordKeyedOriginalClassification(t *testing.T) {
	const revision = 7
	s, keyed := keyedOAuthFirstPasswordFixture(t)
	native := s.native.read()
	r := keyedOAuthFirstPasswordNativeRequest(keyed, "AwMDAwMDAwMDAwMDAwMDAw")
	decision := func(outcome authorization.Outcome, err error) decideFunc {
		return func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: outcome, Revision: revision}, err
		}
	}
	for name, c := range map[string]struct {
		decide         decideFunc
		origin         string
		keyed, unkeyed error
	}{
		"origin": {decision(authorization.Allow, nil), "https://foreign.invalid", identity.ProofDeniedError{}, identity.ForbiddenError{}},
		"deny":   {decision(authorization.Deny, nil), native.c.Origin, identity.ProofDeniedError{}, identity.ForbiddenError{}},
		"outage": {decision(0, authorization.ErrDecisionUnavailable), native.c.Origin, identity.UnavailableError{}, identity.UnavailableError{}},
	} {
		native.c.Coordinator.AdmissionPolicy = &kernel.CommandQueryPolicy{Authorization: c.decide, Clock: clock.System{}, PolicyVersion: revision}
		b := native.binding("AwMDAwMDAwMDAwMDAwMDAw", r.TenantID, r.UserID)
		request := r
		request.Origin = c.origin
		if _, _, err := native.prepareKeyedOriginal(t.Context(), request, b); err != c.keyed {
			t.Fatal("keyed original misclassified", name, err)
		}
		if _, _, err := native.prepareOriginal(t.Context(), request, b); err != c.unkeyed {
			t.Fatal("unkeyed original changed class", name, err)
		}
	}
}
