package risk

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func phoneOTPSigninCaptchaBinding(t *testing.T) (EvaluateRequest, FlowContext) {
	t.Helper()
	request := signupCaptchaRequest()
	request.Context.Operation = "identity.phone.signin"
	input := signupCaptchaFlow()
	input.Operation = request.Context.Operation
	flow, err := NewFlowContext(input)
	if err != nil {
		t.Fatal(err)
	}
	return request, flow
}

// The SMS-code signin selection is its own: it requires exact original-flow
// evidence for identity.phone.signin and leaves email OTP signin, phone
// password signin and every other operation unchanged.
func TestPhoneOTPSigninCaptchaRequiresExactAuthenticatedUse(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	base := phoneSigninCaptchaPolicy(t)
	selected, err := base.WithPhoneOTPSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	if repeated, err := selected.WithPhoneOTPSigninCaptcha(); err != nil || repeated != selected {
		t.Fatal("repeated phone OTP signin selection changed immutable policy", err)
	}
	evaluator := phoneSigninCaptchaEvaluator(t, selected, &now)
	request, flow := phoneOTPSigninCaptchaBinding(t)
	input, _ := flow.Bindings()
	use := signupCaptchaUse(t, input, request.Context.Attempt, now)
	if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Deny {
		t.Fatal("ordinary evaluation bypassed selected phone OTP signin CAPTCHA", err)
	}
	result, err := evaluator.EvaluatePhoneOTPSigninWithCaptcha(t.Context(), request, flow, func(call context.Context, scope Context) (CaptchaEvidenceUse, error) {
		if _, bounded := call.Deadline(); !bounded || scope.Tenant != request.Context.Tenant || scope.Operation != request.Context.Operation || scope.Attempt != request.Context.Attempt {
			t.Fatal("phone OTP signin reader lost bounded consuming-command scope")
		}
		return use, nil
	})
	if err != nil || result.Decision.Action != Allow || result.provenance == nil {
		t.Fatal("matching original phone OTP signin evidence did not allow", err)
	}
	// The email OTP entry cannot consume the phone selection, nor the reverse.
	if _, err := evaluator.EvaluateOTPSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("email OTP entry consulted phone evidence")
		return use, nil
	}); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("email OTP entry admitted the phone selection", err)
	}
	ordinary := phoneSigninCaptchaEvaluator(t, base, &now)
	if result, err := ordinary.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Allow {
		t.Fatal("selection changed the unselected original policy", err)
	}
	if _, err := ordinary.EvaluatePhoneOTPSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("unselected phone OTP signin consulted scoped evidence")
		return use, nil
	}); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("unselected policy admitted the scoped entry", err)
	}
	otpSelected, err := base.WithOTPSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := phoneSigninCaptchaEvaluator(t, otpSelected, &now).EvaluatePhoneOTPSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("email OTP selection consulted phone evidence")
		return use, nil
	}); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("email OTP selection admitted phone signin", err)
	}
	for action := range canonicalOperations {
		before, beforeErr := base.Admit(action)
		after, afterErr := selected.Admit(action)
		if beforeErr != nil || afterErr != nil || before.PolicyVersion != after.PolicyVersion || before.Preflight != after.Preflight || before.Profile.Phase != after.Profile.Phase || !slices.Equal(before.Profile.Dimensions, after.Profile.Dimensions) {
			t.Fatal("phone OTP signin selection changed existing operation identity", action)
		}
		if action != request.Context.Operation && !slices.Equal(before.Profile.RequiredSignals, after.Profile.RequiredSignals) {
			t.Fatal("phone OTP signin selection changed another operation's signals", action)
		}
	}
}
