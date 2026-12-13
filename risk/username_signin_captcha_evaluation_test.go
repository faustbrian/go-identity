package risk

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func usernameSigninCaptchaRequest() EvaluateRequest {
	r := signupCaptchaRequest()
	r.Context.Operation = "identity.username.signin"
	return r
}

func usernameSigninCaptchaFlow(t *testing.T) FlowContext {
	t.Helper()
	f := signupCaptchaFlow()
	f.Operation = "identity.username.signin"
	flow, err := NewFlowContext(f)
	if err != nil {
		t.Fatal(err)
	}
	return flow
}

func TestUsernamePasswordSigninCaptchaRequiresExactAuthenticatedUse(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	base := phoneSigninCaptchaPolicy(t)
	selected, err := base.WithUsernamePasswordSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	e := phoneSigninCaptchaEvaluator(t, selected, &now)
	r, flow := usernameSigninCaptchaRequest(), usernameSigninCaptchaFlow(t)
	f, _ := flow.Bindings()
	use := signupCaptchaUse(t, f, r.Context.Attempt, now)
	got, err := e.Evaluate(t.Context(), r)
	if err != nil || got.Decision.Action != Deny {
		t.Fatal("selected username signin without authenticated use did not deny", err)
	}
	got, err = e.EvaluateUsernameSigninWithCaptcha(t.Context(), r, flow, func(ctx context.Context, binding Context) (CaptchaEvidenceUse, error) {
		if _, ok := ctx.Deadline(); !ok || binding.Tenant != r.Context.Tenant || binding.Operation != r.Context.Operation || binding.Attempt != r.Context.Attempt {
			t.Fatal("username signin CAPTCHA reader lost its bounded command scope")
		}
		return use, nil
	})
	if err != nil || got.Decision.Action != Allow || got.provenance == nil {
		t.Fatal("selected username signin rejected authenticated same-flow use", err)
	}
	signal := got.provenance.signals[1]
	if signal.ObservedAt != use.Prepared().Original.PreparedAt || signal.ExpiresAt != use.Prepared().ExpiresAt {
		t.Fatal("username signin evaluation renewed original signed evidence interval")
	}
	ordinary := phoneSigninCaptchaEvaluator(t, base, &now)
	got, err = ordinary.Evaluate(t.Context(), r)
	if err != nil || got.Decision.Action != Allow {
		t.Fatal("unselected username signin changed", err)
	}
	if _, err := ordinary.EvaluateUsernameSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("unselected username signin consulted scoped CAPTCHA")
		return use, nil
	}); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("unselected username signin accepted scoped entry", err)
	}
	for action := range canonicalOperations {
		before, beforeErr := base.Admit(action)
		after, afterErr := selected.Admit(action)
		if beforeErr != nil || afterErr != nil || before.PolicyVersion != after.PolicyVersion || before.Preflight != after.Preflight || !slices.Equal(before.Profile.Dimensions, after.Profile.Dimensions) || before.Profile.Phase != after.Profile.Phase {
			t.Fatal("username signin selection changed existing operation identity", action)
		}
		if action != r.Context.Operation && !slices.Equal(before.Profile.RequiredSignals, after.Profile.RequiredSignals) {
			t.Fatal("username signin selection changed another operation's signals", action)
		}
	}
	combined, err := selected.WithPhonePasswordSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	combined, err = combined.WithPasswordSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []Action{"identity.username.signin", "identity.phone.password-signin", "identity.password.signin"} {
		admission, err := combined.Admit(action)
		if err != nil || !slices.Equal(admission.Profile.RequiredSignals, []string{"status", "captcha"}) {
			t.Fatal("username, phone and verified-email selections did not compose", action, err)
		}
	}
	repeated, err := selected.WithUsernamePasswordSigninCaptcha()
	if err != nil || repeated.state != selected.state {
		t.Fatal("repeated username selection changed policy", err)
	}
	if _, err := (Policy{}).WithUsernamePasswordSigninCaptcha(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("zero policy selected username CAPTCHA", err)
	}
}

func TestUsernamePasswordSigninCaptchaRejectsMismatchedUse(t *testing.T) {
	for _, scenario := range []string{"tenant", "email", "phone", "command", "preauth", "anonymous-flow", "challenge", "fingerprint", "subject", "authenticated", "policy", "zero"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			p, err := phoneSigninCaptchaPolicy(t).WithUsernamePasswordSigninCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "policy" {
				state := *p.state
				state.version++
				p = Policy{state: &state}
			}
			e := phoneSigninCaptchaEvaluator(t, p, &now)
			r, flow := usernameSigninCaptchaRequest(), usernameSigninCaptchaFlow(t)
			f, _ := flow.Bindings()
			consumer := r.Context.Attempt
			switch scenario {
			case "tenant":
				f.Tenant = "foreign"
			case "email":
				f.Operation = "identity.password.signin"
			case "phone":
				f.Operation = "identity.phone.password-signin"
			case "command":
				consumer = "AwMDAwMDAwMDAwMDAwMDAw"
			case "preauth":
				f.PreAuthTransaction = "other"
			case "anonymous-flow":
				f.AnonymousFlow = "other"
			case "challenge":
				f.ChallengeID = "other"
			case "fingerprint":
				f.RequestFingerprint = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			case "subject":
				f.AnonymousFlow, f.Subject = "", "user"
			case "authenticated":
				f.Kind, f.AnonymousFlow, f.Subject, f.PreAuthTransaction, f.Session = FlowAuthenticated, "", "user", "", "session"
			}
			use := signupCaptchaUse(t, f, consumer, now)
			if scenario == "zero" {
				use = CaptchaEvidenceUse{}
			}
			got, err := e.EvaluateUsernameSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
			if err == nil && got.Decision.Action != Deny || got.Decision.Action == Allow {
				t.Fatal("mismatched CAPTCHA use admitted username signin", err)
			}
		})
	}
}

func TestUsernamePasswordSigninCaptchaNeverFallsBackOrRenewsExpiry(t *testing.T) {
	for _, scenario := range []string{"unavailable", "panic", "expired", "late"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			p, err := testPolicy(t).WithUsernamePasswordSigninCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			generic := cleanSource("captcha")
			generic.Read = func(context.Context, Context) (Signal, error) {
				t.Fatal("selected username signin used a generic CAPTCHA reader")
				return Signal{}, nil
			}
			e := phoneSigninCaptchaEvaluator(t, p, &now, cleanSource("status"), generic)
			r, flow := usernameSigninCaptchaRequest(), usernameSigninCaptchaFlow(t)
			f, _ := flow.Bindings()
			use := signupCaptchaUse(t, f, r.Context.Attempt, now)
			if scenario == "expired" {
				now = use.Prepared().ExpiresAt
			}
			got, err := e.EvaluateUsernameSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
				switch scenario {
				case "unavailable":
					return use, ErrEvidenceUnavailable
				case "panic":
					panic("synthetic unavailable provider")
				case "late":
					now = now.Add(2 * time.Second)
				}
				return use, nil
			})
			if err == nil && got.Decision.Action != Deny || got.Decision.Action == Allow {
				t.Fatal("unavailable, expired or late CAPTCHA admitted username signin", err)
			}
		})
	}
}

func TestUsernamePasswordSigninCaptchaRejectsUnsupportedEntryBeforeWork(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	p, err := phoneSigninCaptchaPolicy(t).WithUsernamePasswordSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	e := phoneSigninCaptchaEvaluator(t, p, &now)
	for _, scenario := range []string{"email", "phone-password", "phone-otp", "username-signup", "mfa", "phase", "flow", "tenant", "subject", "nil-reader", "nil-context", "cancelled", "zero-evaluator"} {
		t.Run(scenario, func(t *testing.T) {
			r, flow := usernameSigninCaptchaRequest(), usernameSigninCaptchaFlow(t)
			f, _ := flow.Bindings()
			ctx := t.Context()
			current := e
			reader := func(context.Context, Context) (CaptchaEvidenceUse, error) {
				t.Fatal("unsupported username signin entry consulted scoped CAPTCHA")
				return CaptchaEvidenceUse{}, nil
			}
			switch scenario {
			case "email":
				r.Context.Operation = "identity.password.signin"
			case "phone-password":
				r.Context.Operation = "identity.phone.password-signin"
			case "phone-otp":
				r.Context.Operation = "identity.phone.signin"
			case "username-signup":
				r.Context.Operation = "identity.username.signup"
			case "mfa":
				r.Context.Operation = "identity.mfa.totp-verify"
			case "phase":
				r.Phase = PhoneResetInitiation
			case "flow":
				flow = FlowContext{}
			case "tenant":
				f.Tenant = "foreign"
				flow, _ = NewFlowContext(f)
			case "subject":
				f.AnonymousFlow, f.Subject = "", "user"
				flow, _ = NewFlowContext(f)
			case "nil-reader":
				reader = nil
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "zero-evaluator":
				current = Evaluator{}
			}
			if _, err := current.EvaluateUsernameSigninWithCaptcha(ctx, r, flow, reader); err == nil {
				t.Fatal("unsupported username signin entry accepted")
			}
		})
	}
}

func TestUsernamePasswordSigninCaptchaPreservesOtherMandatorySignals(t *testing.T) {
	for _, scenario := range []struct {
		name  string
		state SignalState
		want  DecisionAction
	}{
		{"deny", SignalDeny, Deny},
		{"step-up", SignalStepUp, StepUp},
		{"throttle", SignalThrottle, Throttle},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			p, err := phoneSigninCaptchaPolicy(t).WithUsernamePasswordSigninCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			status := cleanSource("status")
			status.Read = func(_ context.Context, c Context) (Signal, error) {
				signal := testSignal(c, "status", scenario.state)
				if scenario.state == SignalThrottle {
					signal.RetryAfter = time.Second
				}
				return signal, nil
			}
			e := phoneSigninCaptchaEvaluator(t, p, &now, status)
			r, flow := usernameSigninCaptchaRequest(), usernameSigninCaptchaFlow(t)
			f, _ := flow.Bindings()
			use := signupCaptchaUse(t, f, r.Context.Attempt, now)
			got, err := e.EvaluateUsernameSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
			if err != nil || got.Decision.Action != scenario.want {
				t.Fatal("username signin CAPTCHA replaced another mandatory signal", err)
			}
			if scenario.state == SignalThrottle && got.Decision.RetryAfter != time.Second {
				t.Fatal("username signin CAPTCHA changed mandatory retry-after")
			}
		})
	}
}
