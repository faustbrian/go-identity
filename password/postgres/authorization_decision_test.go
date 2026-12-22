package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type authorizationDecision func(context.Context, authorization.DecisionContext) (authorization.Decision, error)

func (f authorizationDecision) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	return f(ctx, c)
}

// Each owner's own decision: only an explicit Deny is forbidden; a Decide
// error, a policy panic or a decision from another revision is a retryable
// outage. Integration denial cases only check err != nil, so this pins the
// exact class.
func TestPasswordOwnerAuthorizationClassifiesDenyAndOutage(t *testing.T) {
	const revision = 9
	b := identity.CommandBinding{TenantID: "tenant", UserID: "user", ActorID: "user", RecordID: "password", OperationID: "identity.password.set"}
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
		Tenant: "tenant", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"},
		Action: "identity.password.set", Resource: authorization.Resource{Type: "identity.user", ID: "user"},
	}}
	policy := func(f authorizationDecision) *kernel.CommandQueryPolicy {
		return &kernel.CommandQueryPolicy{Authorization: f, Clock: clock.System{}, PolicyVersion: revision}
	}
	owners := map[string]func(*kernel.CommandQueryPolicy) error{
		"admin-set": func(p *kernel.CommandQueryPolicy) error {
			s := &AdminPasswordSetService{}
			s.c.Coordinator.AdmissionPolicy = p
			return s.authorize(t.Context(), caller, b)
		},
		"first-password": func(p *kernel.CommandQueryPolicy) error {
			s := &firstPasswordService{}
			s.c.Coordinator.AdmissionPolicy = p
			return s.authorize(t.Context(), caller, b)
		},
		"oauth-first-password": func(p *kernel.CommandQueryPolicy) error {
			s := &oauthFirstPasswordService{}
			s.c.Coordinator.AdmissionPolicy = p
			return s.authorize(t.Context(), caller, b)
		},
	}
	decisions := map[string]struct {
		decide authorizationDecision
		want   error
	}{
		"allow": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: revision}, nil
		}, nil},
		"deny": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Deny, Revision: revision}, nil
		}, identity.ForbiddenError{}},
		"error": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}, identity.UnavailableError{}},
		"panic": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{}, authorization.ErrPolicyPanic
		}, identity.UnavailableError{}},
		"stale": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: revision + 1}, nil
		}, identity.UnavailableError{}},
	}
	for owner, authorize := range owners {
		for name, d := range decisions {
			err := authorize(policy(d.decide))
			if d.want == nil && err != nil || d.want != nil && !errors.Is(err, d.want) {
				t.Fatal("owner decision misclassified", owner, name, err)
			}
		}
	}
}
