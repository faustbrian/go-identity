package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizePreparePreservesCancellationDuringPolicy(t *testing.T) {
	spec := anonymizationProofIntent()
	_, caller := queryInputs(spec.Binding)
	caller.PolicyRevision = 3
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: queryDecision(func(work context.Context, _ authorization.DecisionContext) (authorization.Decision, error) {
		cancel()
		return authorization.Decision{}, work.Err()
	})}
	service := &UserAnonymizeService[struct{}]{owner: &CreationUnitOfWork{
		coordinator: &Coordinator{maximumDuration: time.Second, admissionPolicy: policy}, retention: 11,
	}, manifest: [32]byte{1}}
	command, err := service.Prepare(ctx, spec.Binding, spec.Reason, caller)
	if command != (identity.Command{}) || !errors.As(err, new(identity.CancelledError)) {
		t.Fatal("cancelled policy did not return typed cancellation without a command", err)
	}
}

func TestUserAnonymizePrepareDeniesBeforePrimaryLookup(t *testing.T) {
	for _, variant := range []struct {
		name        string
		edit        func(*identity.CommandBinding, *identity.PolicyReason, *authorization.DecisionContext)
		outcome     authorization.Outcome
		revision    authorization.Revision
		policyErr   error
		invalid     bool
		unavailable bool
	}{
		{name: "policy denies", outcome: authorization.Deny, revision: 3},
		{name: "binding revision is not configured", outcome: authorization.Allow, revision: 3,
			edit: func(b *identity.CommandBinding, _ *identity.PolicyReason, _ *authorization.DecisionContext) {
				b.PolicyVersion++
			}},
		{name: "decision revision is not current", outcome: authorization.Allow, revision: 2},
		{name: "caller is not bound actor", outcome: authorization.Allow, revision: 3,
			edit: func(_ *identity.CommandBinding, _ *identity.PolicyReason, dc *authorization.DecisionContext) {
				dc.Request.Subject.ID = "other-admin"
			}},
		{name: "caller is not bound tenant", outcome: authorization.Allow, revision: 3,
			edit: func(_ *identity.CommandBinding, _ *identity.PolicyReason, dc *authorization.DecisionContext) {
				dc.Request.Tenant = "other-tenant"
			}},
		{name: "caller is not bound target", outcome: authorization.Allow, revision: 3,
			edit: func(_ *identity.CommandBinding, _ *identity.PolicyReason, dc *authorization.DecisionContext) {
				dc.Request.Resource.ID = "other-user"
			}},
		{name: "distinct administrator required", outcome: authorization.Allow, revision: 3, invalid: true,
			edit: func(b *identity.CommandBinding, _ *identity.PolicyReason, _ *authorization.DecisionContext) {
				b.ActorID = identity.ActorID(b.UserID)
			}},
		{name: "missing command ID", invalid: true,
			edit: func(b *identity.CommandBinding, _ *identity.PolicyReason, _ *authorization.DecisionContext) {
				b.CommandID = ""
			}},
		{name: "missing reason", invalid: true,
			edit: func(_ *identity.CommandBinding, reason *identity.PolicyReason, _ *authorization.DecisionContext) {
				*reason = ""
			}},
		{name: "policy unavailable", outcome: authorization.Allow, revision: 3, policyErr: errors.New("private policy detail"), unavailable: true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			spec := anonymizationProofIntent()
			_, caller := queryInputs(spec.Binding)
			caller.PolicyRevision = 3
			if variant.edit != nil {
				variant.edit(&spec.Binding, &spec.Reason, &caller)
			}
			decisions := 0
			policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: queryDecision(func(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
				decisions++
				if _, ok := ctx.Deadline(); !ok || dc.Request.Environment.Time.IsZero() {
					t.Fatal("preparation authorization was not bounded and current")
				}
				admission, ok := dc.Request.Resource.Attributes["identity.command.read-admission"].Bool()
				if !ok || !admission {
					t.Fatal("preparation used receipt recovery policy instead of admission policy")
				}
				return authorization.Decision{Outcome: variant.outcome, Revision: variant.revision}, variant.policyErr
			})}
			// No primary exists, so a storage-dependent denial cannot satisfy the
			// expected policy/structural error by finding no matching fixture user.
			service := &UserAnonymizeService[struct{}]{owner: &CreationUnitOfWork{
				coordinator: &Coordinator{maximumDuration: time.Second, admissionPolicy: policy}, retention: 11,
			}, manifest: [32]byte{1}}
			command, err := service.Prepare(context.Background(), spec.Binding, spec.Reason, caller)
			if command != (identity.Command{}) || err == nil {
				t.Fatal("denied preparation returned an original command")
			}
			switch {
			case variant.invalid:
				if !errors.As(err, new(identity.InvalidInputError)) || decisions != 0 {
					t.Fatal("invalid structural intent reached policy or SQL", err)
				}
			case variant.unavailable:
				if !errors.As(err, new(identity.UnavailableError)) || decisions != 1 {
					t.Fatal("policy failure did not fail closed", err)
				}
			default:
				if !errors.As(err, new(identity.ForbiddenError)) {
					t.Fatal("policy or caller denial did not precede SQL", err)
				}
			}
		})
	}
}
