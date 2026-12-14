package risk

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func anonymousSigninCaptchaBinding(t *testing.T) (EvaluateRequest, FlowContext) {
	t.Helper()
	request := signupCaptchaRequest()
	request.Context.Operation = "identity.anonymous.signin"
	input := captchaFlowInput()
	input.Operation = request.Context.Operation
	flow, err := NewFlowContext(input)
	if err != nil {
		t.Fatal(err)
	}
	return request, flow
}

func TestAnonymousSigninCaptchaRequiresSelectedOriginalFlow(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	base := phoneSigninCaptchaPolicy(t)
	selected, err := base.WithAnonymousSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	if repeated, err := selected.WithAnonymousSigninCaptcha(); err != nil || repeated != selected {
		t.Fatal("repeated anonymous signin selection changed the policy", err)
	}
	request, flow := anonymousSigninCaptchaBinding(t)
	input, _ := flow.Bindings()
	use := signupCaptchaUse(t, input, request.Context.Attempt, now)
	evaluator := phoneSigninCaptchaEvaluator(t, selected, &now)
	if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Deny {
		t.Fatal("ordinary evaluation bypassed selected anonymous signin CAPTCHA", err)
	}
	result, err := evaluator.EvaluateAnonymousSigninWithCaptcha(t.Context(), request, flow, func(call context.Context, scope Context) (CaptchaEvidenceUse, error) {
		if _, bounded := call.Deadline(); !bounded || scope.Tenant != request.Context.Tenant || scope.Operation != request.Context.Operation || scope.Attempt != request.Context.Attempt {
			t.Fatal("anonymous signin reader lost its bounded command scope")
		}
		return use, nil
	})
	if err != nil || result.Decision.Action != Allow || result.provenance == nil || result.provenance.owner != evaluator.state {
		t.Fatal("anonymous signin rejected selected original evidence", err)
	}
	signal := result.provenance.signals[1]
	if signal.ObservedAt != use.Prepared().Original.PreparedAt || signal.ExpiresAt != use.Prepared().ExpiresAt {
		t.Fatal("anonymous signin renewed the original signed evidence interval")
	}
	ordinary := phoneSigninCaptchaEvaluator(t, base, &now)
	if result, err := ordinary.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Allow {
		t.Fatal("unselected anonymous signin default changed", err)
	}
	if _, err := ordinary.EvaluateAnonymousSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("unselected anonymous signin consulted owned CAPTCHA")
		return use, nil
	}); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("unselected anonymous signin admitted the owned entry", err)
	}
	input.PreAuthTransaction = "another-original-transaction"
	otherUse := signupCaptchaUse(t, input, request.Context.Attempt, now)
	if result, err := evaluator.EvaluateAnonymousSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		return otherUse, nil
	}); err != nil || result.Decision.Action != Deny {
		t.Fatal("anonymous signin accepted evidence from another original flow", err)
	}
}

func TestAnonymousSigninCaptchaPreservesCounterIdentityAndOtherSelections(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	base := phoneSigninCaptchaPolicy(t)
	selected, err := base.WithAnonymousSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	request, _ := anonymousSigninCaptchaBinding(t)
	before, _ := base.Admit(request.Context.Operation)
	after, err := selected.Admit(request.Context.Operation)
	if err != nil || after.PolicyVersion != before.PolicyVersion || !slices.Equal(after.Profile.Dimensions, before.Profile.Dimensions) || after.Profile.Phase != before.Profile.Phase {
		t.Fatal("anonymous signin changed its existing counter profile", err)
	}
	material := [32]byte{0x31}
	key, err := NewCounterDigestKey(7, material[:])
	if err != nil {
		t.Fatal(err)
	}
	var originalFingerprint string
	for i, policy := range []Policy{base, selected} {
		counter, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: policy, Keys: []CounterDigestKey{key}, Clock: func() time.Time { return now }, Timeout: time.Second,
			Store: counterStoreFunc(func(context.Context, CounterCommand) (CounterResult, error) {
				t.Fatal("counter scope preparation mutated state")
				return CounterResult{}, nil
			})})
		if err != nil {
			t.Fatal(err)
		}
		command, err := counter.Prepare(request.Context, counterSubject(), BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			originalFingerprint = command.Bindings().Fingerprint
		} else if command.Bindings().Fingerprint != originalFingerprint {
			t.Fatal("anonymous signin CAPTCHA reset the existing counter identity")
		}
	}
	combined, err := selected.WithMagicLinkRequestCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	evaluator := phoneSigninCaptchaEvaluator(t, combined, &now)
	for _, operation := range []Action{"identity.anonymous.signin", "identity.magic-link.request"} {
		request.Context.Operation = operation
		if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Deny {
			t.Fatal("combining selections lost an existing owned CAPTCHA requirement", err)
		}
	}
	for _, operation := range []Action{"identity.password.signin", "identity.magic-link.consume", "identity.password.reset-request"} {
		request.Context.Operation = operation
		if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Allow {
			t.Fatal("anonymous signin selection changed an unselected operation", err)
		}
	}
}

func TestAnonymousSigninCaptchaNeverFallsBackOrRenewsEvidence(t *testing.T) {
	for _, scenario := range []string{"missing", "unavailable", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			selected, err := testPolicy(t).WithAnonymousSigninCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			generic := cleanSource("captcha")
			generic.Read = func(context.Context, Context) (Signal, error) {
				t.Fatal("selected anonymous signin used generic CAPTCHA authority")
				return Signal{}, nil
			}
			evaluator := phoneSigninCaptchaEvaluator(t, selected, &now, cleanSource("status"), generic)
			request, flow := anonymousSigninCaptchaBinding(t)
			input, _ := flow.Bindings()
			use := signupCaptchaUse(t, input, request.Context.Attempt, now)
			if scenario == "expired" {
				now = use.Prepared().ExpiresAt
			}
			result, err := evaluator.EvaluateAnonymousSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
				if scenario == "missing" {
					return CaptchaEvidenceUse{}, nil
				}
				if scenario == "unavailable" {
					return use, ErrEvidenceUnavailable
				}
				return use, nil
			})
			if result.Decision.Action == Allow || err == nil && result.Decision.Action != Deny {
				t.Fatal("missing, unavailable or expired evidence admitted anonymous signin", err)
			}
		})
	}
}

func TestAnonymousSigninCaptchaRetainsMandatoryRiskAndFixedOperation(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	selected, err := phoneSigninCaptchaPolicy(t).WithAnonymousSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []SignalState{SignalDeny, SignalThrottle} {
		status := cleanSource("status")
		status.Read = func(_ context.Context, c Context) (Signal, error) {
			signal := testSignal(c, "status", state)
			if state == SignalThrottle {
				signal.RetryAfter = time.Second
			}
			return signal, nil
		}
		evaluator := phoneSigninCaptchaEvaluator(t, selected, &now, status)
		request, flow := anonymousSigninCaptchaBinding(t)
		input, _ := flow.Bindings()
		use := signupCaptchaUse(t, input, request.Context.Attempt, now)
		result, err := evaluator.EvaluateAnonymousSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
		want := Deny
		if state == SignalThrottle {
			want = Throttle
		}
		if err != nil || result.Decision.Action != want {
			t.Fatal("anonymous signin CAPTCHA overrode mandatory risk", err)
		}
		request.Context.Operation = "identity.password.signin"
		if _, err := evaluator.EvaluateAnonymousSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
			t.Fatal("anonymous signin evaluator consulted evidence for another operation")
			return use, nil
		}); !errors.Is(err, ErrInvalidAction) {
			t.Fatal("anonymous signin evaluator admitted another operation", err)
		}
	}
}
