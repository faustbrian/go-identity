package postgres

import (
	"context"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
)

func TestSSODomainChallengeExecutionIdentityPreservesReservationInFinalCheck(t *testing.T) {
	for _, name := range []string{"apply", "final", "foreign instance", "reconstructed command", "changed intent", "admission", "detached", "missing reservation", "missing plan", "wrong binding", "wrong feature", "zero fingerprint", "wrong generation", "zero generation", "cancelled", "nil context"} {
		t.Run(name, func(t *testing.T) {
			spec, intent := domainChallengeCommandFixture(t)
			command, err := identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
			if err != nil {
				t.Fatal(err)
			}
			owner := &domainChallengeOwner{}
			registration := &FeatureRegistration{Operation: spec.Operation, Contributor: owner.Descriptor()}
			life := SSODomainChallengeLifecycle(intent.Generation)
			plan := &admittedKernelPlan{binding: spec.Binding, feature: registration, lifecycle: &life, fingerprint: [32]byte{7}}
			w := Work{state: &workState{ctx: t.Context(), binding: spec.Binding, generation: 4, feature: registration, lifecycle: &workLifecycle{plan: life}, subjectType: "sso_domain_challenge", featureInvocation: owner, featureCommitting: true, featureCommitCommand: &command, execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 4}}}}}
			ctx := t.Context()
			candidate, selected := command, FeatureExecutionContributor(owner)
			switch name {
			case "apply":
				w.state.featureCommitting, w.state.featureApplying, w.state.featureCommitCommand, w.state.featureApplyCommand = false, true, nil, &command
			case "foreign instance":
				selected = &domainChallengeOwner{}
			case "reconstructed command":
				candidate, err = identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
			case "changed intent":
				intent.OwnershipVersion++
			case "admission":
				w.state.featureCommitting, w.state.featureCommitCommand, w.state.featurePreparationCommand, w.state.featurePreparationPlan = false, nil, &command, plan
			case "detached":
				w.state.featureInvocation = nil
			case "missing reservation":
				w.state.execution.reservation = nil
			case "missing plan":
				w.state.execution.reservation.plan = nil
			case "wrong binding":
				plan.binding.RecordID = "other-claim"
			case "wrong feature":
				changed := *registration
				changed.Contributor.ContractID = "other"
				plan.feature = &changed
			case "zero fingerprint":
				plan.fingerprint = [32]byte{}
			case "wrong generation":
				w.state.execution.reservation.journal.generation++
			case "zero generation":
				w.state.generation = 0
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil context":
				ctx = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			//glippy:ignore nil-flow -- The nil-context case proves rejection without exposing the original reservation tuple or starting SQL.
			binding, fingerprint, generation, err := w.SSODomainChallengeExecutionIdentity(ctx, selected, candidate, intent)
			allowed := name == "apply" || name == "final"
			if (err == nil) != allowed {
				t.Fatalf("reservation identity allowed=%v: %v", allowed, err)
			}
			if allowed && (binding != spec.Binding || fingerprint != ([32]byte{7}) || generation != 4) {
				t.Fatal("typed identity changed original reservation tuple")
			}
			if !allowed && (binding != (identity.CommandBinding{}) || fingerprint != ([32]byte{}) || generation != 0) {
				t.Fatal("denied phase disclosed reservation identity")
			}
			if w.state.sqlStarted {
				t.Fatal("reservation accessor performed SQL")
			}
		})
	}
}
