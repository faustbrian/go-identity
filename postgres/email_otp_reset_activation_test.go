package postgres

import (
	"context"
	"reflect"
	"testing"
)

func TestEmailOTPResetActivationNativePreparationAndRestoration(t *testing.T) {
	for _, stage := range []string{"original", "restored", "custody", "early-admission", "writer"} {
		t.Run(stage, func(t *testing.T) {
			spec, plan := emailOTPResetPlanFixture(t)
			input, generated := emailOTPResetTypedCommands(t, spec)
			c, plan := emailOTPResetDeclaredOwners(t, spec, plan)
			switch stage {
			case "original":
				prepared, err := c.PrepareFeaturePreparationPlan(input, plan)
				if err != nil || prepared.Feature == nil || *prepared.Feature != *plan.Feature || preparationProtected(prepared) || !preparationFinalDeclaration(spec.Binding, prepared, plan) {
					t.Fatal("original compound input cannot enter its exact native preparation", err)
				}
			case "restored":
				q, restored, admitted, err := c.prepareRestoredFeature(spec.Binding, generated, plan)
				if err != nil || admitted == nil || q.source == nil || restored.Feature == nil || *restored.Feature != *plan.Feature || admitted.binding != spec.Binding {
					t.Fatal("original generated output cannot restore its consuming phases", err)
				}
			case "custody":
				got, ok := otpCommandSpec(generated, plan)
				if !ok || !reflect.DeepEqual(got, spec) {
					t.Fatal("selected generated OTP custody unavailable")
				}
				if _, ok := otpCommandSpec(input, plan); ok {
					t.Fatal("unhashed original input became generated OTP custody")
				}
			case "early-admission":
				if !otpFeatureInputAdmissionRequired(plan) {
					t.Fatal("wrong-code path can skip the original native admission")
				}
				_, _, admitted, err := c.prepareRestoredFeature(spec.Binding, generated, plan)
				if err != nil || admitted == nil {
					t.Fatal("prepare restored feature", err)
				}
				w := Work{state: &workState{ctx: context.Background(), binding: spec.Binding, registry: c.registry.state, feature: admitted.feature, lifecycle: &workLifecycle{plan: *admitted.lifecycle}}}
				// The deliberate native denial must stop the counted attempt before
				// OTP comparison or SQL, rather than silently skipping this owner.
				if err := c.admitOTPFeatureInput(context.Background(), w, generated, admitted); err == nil || w.state.failed == nil || w.state.sqlStarted {
					t.Fatal("native original-input denial was skipped before code metering")
				}
			case "writer":
				intent, err := decodeCredentialReset(spec)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := credentialResetCommand(resetMappingPhase{intent: intent}, generated, plan); err != nil || got != intent {
					t.Fatal("selected generated input cannot select its canonical password writer", err)
				}
			}
		})
	}
}

func TestEmailOTPResetActivationRejectsIncompleteRestoredConjunction(t *testing.T) {
	for name, mutate := range map[string]func(*CommandPlan){
		"no proof":       func(p *CommandPlan) { p.Capability = nil },
		"ordinary proof": func(p *CommandPlan) { p.Capability.Purpose = "identity.password.reset-complete" },
		"no OTP":         func(p *CommandPlan) { p.OTP = nil },
		"check only":     func(p *CommandPlan) { p.OTP.Mode = OTPCheck },
		"foreign schema": func(p *CommandPlan) { p.Feature.Operation.SchemaVersion++ },
		"foreign writer": func(p *CommandPlan) { p.Feature.Contributor = otpDescriptor() },
		"no native OTP": func(p *CommandPlan) {
			for i, d := range p.Contributors {
				if d == otpDescriptor() {
					p.Contributors = append(p.Contributors[:i], p.Contributors[i+1:]...)
					return
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			spec, plan := emailOTPResetPlanFixture(t)
			_, generated := emailOTPResetTypedCommands(t, spec)
			c, plan := emailOTPResetDeclaredOwners(t, spec, plan)
			mutate(&plan)
			if _, _, admitted, err := c.prepareRestoredFeature(spec.Binding, generated, plan); err == nil || admitted != nil {
				t.Fatal("incomplete selected conjunction entered consuming restoration")
			}
		})
	}
}

func TestEmailOTPResetActivationLendsOnlyOriginalCookieDuringOTPDispatch(t *testing.T) {
	spec, plan := emailOTPResetPlanFixture(t)
	_, generated := emailOTPResetTypedCommands(t, spec)
	c, plan := emailOTPResetDeclaredOwners(t, spec, plan)
	owner := &otpCookieDispatchProbe{want: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	entries := make([]Contributor, 0, len(c.registry.state.entries))
	for _, entry := range c.registry.state.entries {
		if entry.descriptor == otpDescriptor() {
			entries = append(entries, owner)
		} else {
			entries = append(entries, entry.contributor)
		}
	}
	registry, err := NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry, plan.Contributors = registry, registry.Descriptors()
	_, _, admitted, err := c.prepareRestoredFeature(spec.Binding, generated, plan)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := Work{state: &workState{ctx: ctx, cancel: cancel, binding: spec.Binding, generation: 1, registry: registry.state}}
	w.state.execution = &domainExecution{coordinator: c, reservation: &reservationState{coordinator: c, plan: admitted, journal: journalReservation{generation: 1}}}
	for _, phase := range []otpExecutionPhase{otpCheck, otpFinalize} {
		if err := c.runOTPExecution(ctx, w, generated, phase); err != nil {
			t.Fatal("original browser custody not lent to selected native OTP phase", err)
		}
	}
	if cookie, err := owner.apply.PreAuthCookie(owner); err == nil || cookie.Token() != "" {
		t.Fatal("returned selected OTP phase retained browser custody")
	}
	if cookie, err := owner.finalize.PreAuthCookie(owner); err == nil || cookie.Token() != "" {
		t.Fatal("returned selected OTP finalizer retained browser custody")
	}
}

func TestEmailOTPResetActivationRejectsMissingInputCredentialFenceBeforeGeneration(t *testing.T) {
	for _, mode := range []string{"no-plan", "wrong-original-binding", "no-repository", "unavailable-primary-reader"} {
		t.Run(mode, func(t *testing.T) {
			spec, declaration := emailOTPResetPlanFixture(t)
			input, _ := emailOTPResetTypedCommands(t, spec)
			c, declaration := emailOTPResetDeclaredOwners(t, spec, declaration)
			_, admitted, _, err := c.prepareFeaturePreparation(input, declaration)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "no-plan":
				admitted = nil
			case "wrong-original-binding":
				admitted.binding.CommandID = "AgICAgICAgICAgICAgICAg"
			case "no-repository":
				admitted.contributors = nil
			}
			w := Work{state: &workState{ctx: context.Background(), binding: spec.Binding}}
			if err := admitResetInputCredential(context.Background(), w, input, admitted); err == nil || w.state.failed == nil || w.state.sqlStarted {
				t.Fatal("raw selected password bypassed its existing primary credential fence")
			}
		})
	}
}
