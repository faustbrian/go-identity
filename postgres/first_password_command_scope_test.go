package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

type firstPasswordCommandGuard interface {
	RequireFirstPasswordCommand(context.Context, FeatureExecutionContributor, identity.Command) error
}

func firstPasswordScopeGuard(t *testing.T, w Work) firstPasswordCommandGuard {
	t.Helper()
	guard, ok := any(w).(firstPasswordCommandGuard)
	if !ok {
		t.Fatal("first-password original command has no closed early-input guard")
	}
	return guard
}

type firstPasswordCommandScopeProbe struct {
	*firstPasswordOTPAdmissionProbe
	retained Work
}

func (p *firstPasswordCommandScopeProbe) AdmitFeaturePreparation(ctx context.Context, w Work, command identity.Command) error {
	p.retained = w
	guard, ok := any(w).(firstPasswordCommandGuard)
	if !ok {
		return invalidWork()
	}
	return guard.RequireFirstPasswordCommand(ctx, p, command)
}

func TestFirstPasswordCommandScopeAcceptsOriginalEarlyOTPAdmission(t *testing.T) {
	c, command, plan, feature, _ := firstPasswordOTPBridgeFixture(t, true)
	probe := &firstPasswordCommandScopeProbe{firstPasswordOTPAdmissionProbe: feature.(*firstPasswordOTPAdmissionProbe)}
	entries := make([]Contributor, len(c.registry.state.entries))
	for n, entry := range c.registry.state.entries {
		entries[n] = entry.contributor
		if sameParticipant(entry.contributor, feature) {
			entries[n] = probe
		}
	}
	r, err := NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	spec, _ := command.PasswordFirstSetFeature()
	_, _, admitted, err := c.prepareOTPReservation(spec.Binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	// Reservation admission has the original journal generation and registry,
	// but deliberately no protected Apply execution or command identity.
	w := Work{state: &workState{ctx: t.Context(), registry: r.state, generation: 1, binding: spec.Binding, feature: plan.Feature, lifecycle: &workLifecycle{plan: *plan.Lifecycle}}}
	if err := c.invokeFeatureInputAdmission(t.Context(), w, command, admitted); err != nil {
		t.Fatal("original first-password input cannot reach its current guards", err)
	}
	if _, _, _, err := w.FeatureCommandIdentity(probe); err == nil {
		t.Fatal("early input admission gained protected Apply identity")
	}
	if err := firstPasswordScopeGuard(t, probe.retained).RequireFirstPasswordCommand(t.Context(), probe, command); err == nil {
		t.Fatal("returned early-input callback retained original command access")
	}
}

func TestFirstPasswordCommandScopeRejectsWrongCommandOwnerAndPhase(t *testing.T) {
	for _, mode := range []string{
		"early-original", "apply-original", "commit-original", "reconstructed", "other-command", "scalar",
		"foreign-owner", "returned", "missing-original", "missing-plan", "missing-registry", "wrong-registry",
		"wrong-binding", "wrong-feature", "check-only", "wrong-subject", "zero-fingerprint", "zero-generation",
		"neither-phase", "mixed-apply", "mixed-commit", "nil-context", "cancelled-context", "closed",
	} {
		t.Run(mode, func(t *testing.T) {
			c, command, plan, owner, _ := firstPasswordOTPBridgeFixture(t, true)
			spec, _ := command.PasswordFirstSetFeature()
			_, _, admitted, err := c.prepareOTPReservation(spec.Binding, command, plan)
			if err != nil {
				t.Fatal(err)
			}
			w := Work{state: &workState{ctx: t.Context(), registry: c.registry.state, generation: 3, binding: spec.Binding, feature: plan.Feature, lifecycle: &workLifecycle{plan: *plan.Lifecycle}, featureInvocation: owner, featurePreparationCommand: &command, featurePreparationPlan: admitted}}
			candidate, participant, ctx := command, owner, t.Context()
			switch mode {
			case "apply-original", "commit-original":
				w.state.featurePreparationCommand, w.state.featurePreparationPlan = nil, nil
				w.state.execution = &domainExecution{coordinator: c, reservation: &reservationState{plan: admitted, journal: journalReservation{generation: 3}}}
				if mode == "apply-original" {
					w.state.featureApplying, w.state.featureApplyCommand = true, &command
				} else {
					w.state.featureCommitting, w.state.featureCommitCommand = true, &command
				}
			case "reconstructed":
				hash, code, bearer, _ := command.PasswordFirstSetCustody()
				candidate, err = identity.NewFeaturePasswordFirstSetCommand(spec, hash, code, bearer)
				if err != nil {
					t.Fatal(err)
				}
			case "other-command":
				spec.Binding.CommandID, _ = identity.NewCommandID()
				candidate = firstPasswordKernelCommand(t, spec)
			case "scalar":
				candidate, _ = identity.NewFeatureCommand(spec)
			case "foreign-owner":
				participant = &firstPasswordOTPAdmissionProbe{&firstPasswordOTPFeatureProbe{}}
			case "returned":
				w.state.featureInvocation = nil
			case "missing-original":
				w.state.featurePreparationCommand = nil
			case "missing-plan":
				w.state.featurePreparationPlan = nil
			case "missing-registry":
				w.state.registry = nil
			case "wrong-registry":
				other, _, _, _, _ := firstPasswordOTPBridgeFixture(t, true)
				w.state.registry = other.registry.state
			case "wrong-binding":
				admitted.binding.CommandID, _ = identity.NewCommandID()
			case "wrong-feature":
				feature := *admitted.feature
				feature.Contributor.Version++
				admitted.feature = &feature
			case "check-only":
				admitted.otp.Mode = OTPCheck
			case "wrong-subject":
				admitted.subjectType = "user"
			case "zero-fingerprint":
				admitted.fingerprint = [32]byte{}
			case "zero-generation":
				w.state.generation = 0
			case "neither-phase":
				w.state.featurePreparationCommand, w.state.featurePreparationPlan = nil, nil
			case "mixed-apply":
				w.state.featureApplying, w.state.featureApplyCommand = true, &command
			case "mixed-commit":
				w.state.featureCommitting, w.state.featureCommitCommand = true, &command
			case "nil-context":
				ctx = nil
			case "cancelled-context":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			case "closed":
				w.state.closed = true
			}
			err = firstPasswordScopeGuard(t, w).RequireFirstPasswordCommand(ctx, participant, candidate)
			valid := mode == "early-original" || mode == "apply-original" || mode == "commit-original"
			if valid && (err != nil || w.state.failed != nil) {
				t.Fatal("original closed first-password phase was rejected", err)
			}
			if !valid && (err == nil || mode != "closed" && w.state.failed == nil) {
				t.Fatal("wrong first-password command or phase did not poison usable Work")
			}
		})
	}
}
