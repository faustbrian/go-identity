package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	clock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// A foreign caller is a definite denial before any native read.
func TestKeyedFirstPasswordPreparationDeniesForeignCaller(t *testing.T) {
	service, request := keyedFirstPasswordUnitFixture(t)
	request.Caller.Request.Subject.ID = "foreign"
	phase := &keyedFirstPasswordPhase{firstPasswordPhase: &firstPasswordPhase{service: service.native.read()}, service: service, request: func() KeyedFirstPasswordRequest { return request }}
	k := kernel.RequestKeyPreparationBinding{Scope: kernel.RequestKeyScope{TenantID: request.TenantID, ActorID: identity.ActorID(request.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.password.set"}, Feature: kernel.FirstPasswordRegistration()}
	wire, err := phase.PrepareRequestKey(t.Context(), k, identity.RequestIntent{})
	if _, denied := err.(identity.ProofDeniedError); !denied || wire != nil {
		t.Fatal("foreign caller was not a definite proof denial", err)
	}
}

// Only an explicit Deny or a foreign caller becomes the definite denial; an
// outage, stale revision or cancellation stays as authorize returned it.
func TestKeyedFirstPasswordAuthorizationSeparatesDenyFromOutage(t *testing.T) {
	const revision = 7
	b := identity.CommandBinding{TenantID: "tenant", UserID: "user", ActorID: "user", RecordID: "password"}
	_, request := keyedFirstPasswordUnitFixture(t)
	caller := request.Caller
	service := func(f decideFunc) *firstPasswordService {
		s := &firstPasswordService{}
		s.c.Coordinator.AdmissionPolicy = &kernel.CommandQueryPolicy{Authorization: f, Clock: clock.System{}, PolicyVersion: revision}
		return s
	}
	for name, c := range map[string]struct {
		decide decideFunc
		caller authorization.SubjectID
		want   error
	}{
		"allow": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: revision}, nil
		}, "user", nil},
		"deny": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Deny, Revision: revision}, nil
		}, "user", identity.ProofDeniedError{}},
		"foreign": {nil, "foreign", identity.ProofDeniedError{}},
		"outage": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}, "user", identity.UnavailableError{}},
		"stale": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: revision - 1}, nil
		}, "user", identity.UnavailableError{}},
	} {
		dc := caller
		dc.Request.Subject.ID = c.caller
		got := keyedFirstPasswordAuthorizationDenial(service(c.decide).authorize(t.Context(), dc, b))
		if got != c.want {
			t.Fatal("first-password authorization misclassified", name, got)
		}
	}
	if got := keyedFirstPasswordAuthorizationDenial(context.Canceled); !errors.Is(got, context.Canceled) {
		t.Fatal("cancellation became a denial", got)
	}
}
