package risk

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func phoneSigninCaptchaRequest() EvaluateRequest {
	r := signupCaptchaRequest()
	r.Context.Operation = "identity.phone.password-signin"
	return r
}

func phoneSigninCaptchaFlow(t *testing.T) FlowContext {
	t.Helper()
	f := signupCaptchaFlow()
	f.Operation = "identity.phone.password-signin"
	flow, err := NewFlowContext(f)
	if err != nil {
		t.Fatal(err)
	}
	return flow
}

func phoneSigninCaptchaPolicy(t *testing.T) Policy {
	t.Helper()
	cfg := testPolicyConfig()
	for i := range cfg.Profiles {
		cfg.Profiles[i].RequiredSignals = []string{"status"}
	}
	p, err := NewPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func phoneSigninCaptchaEvaluator(t *testing.T, p Policy, now *time.Time, sources ...Source) Evaluator {
	t.Helper()
	if len(sources) == 0 {
		sources = []Source{cleanSource("status")}
	}
	e, err := NewEvaluator(EvaluatorConfig{Policy: p, Clock: func() time.Time { return *now }, Timeout: time.Second, Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPhonePasswordSigninCaptchaRequiresExactAuthenticatedUse(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	base := phoneSigninCaptchaPolicy(t)
	selected, err := base.WithPhonePasswordSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	e := phoneSigninCaptchaEvaluator(t, selected, &now)
	r, flow := phoneSigninCaptchaRequest(), phoneSigninCaptchaFlow(t)
	f, _ := flow.Bindings()
	use := signupCaptchaUse(t, f, r.Context.Attempt, now)
	got, err := e.Evaluate(t.Context(), r)
	if err != nil || got.Decision.Action != Deny {
		t.Fatal("selected phone signin without authenticated use did not deny", err)
	}
	got, err = e.EvaluatePhoneSigninWithCaptcha(t.Context(), r, flow, func(ctx context.Context, binding Context) (CaptchaEvidenceUse, error) {
		if _, ok := ctx.Deadline(); !ok || binding.Tenant != r.Context.Tenant || binding.Operation != r.Context.Operation || binding.Attempt != r.Context.Attempt {
			t.Fatal("phone signin CAPTCHA reader lost its bounded command scope")
		}
		return use, nil
	})
	if err != nil || got.Decision.Action != Allow || got.provenance == nil {
		t.Fatal("selected phone signin rejected authenticated same-flow use", err)
	}
	signal := got.provenance.signals[1]
	if signal.ObservedAt != use.Prepared().Original.PreparedAt || signal.ExpiresAt != use.Prepared().ExpiresAt {
		t.Fatal("phone signin evaluation renewed original signed evidence interval")
	}
	ordinary := phoneSigninCaptchaEvaluator(t, base, &now)
	got, err = ordinary.Evaluate(t.Context(), r)
	if err != nil || got.Decision.Action != Allow {
		t.Fatal("unselected phone signin changed", err)
	}
	if _, err := ordinary.EvaluatePhoneSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("unselected phone signin consulted scoped CAPTCHA")
		return use, nil
	}); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("unselected phone signin accepted scoped entry", err)
	}
	for action := range canonicalOperations {
		before, beforeErr := base.Admit(action)
		after, afterErr := selected.Admit(action)
		if beforeErr != nil || afterErr != nil || before.PolicyVersion != after.PolicyVersion || before.Preflight != after.Preflight || !slices.Equal(before.Profile.Dimensions, after.Profile.Dimensions) || before.Profile.Phase != after.Profile.Phase {
			t.Fatal("phone signin selection changed existing operation identity", action)
		}
		if action != r.Context.Operation && !slices.Equal(before.Profile.RequiredSignals, after.Profile.RequiredSignals) {
			t.Fatal("phone signin selection changed another operation's signals", action)
		}
	}
	combined, err := selected.WithPasswordSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []Action{"identity.phone.password-signin", "identity.password.signin"} {
		admission, err := combined.Admit(action)
		if err != nil || !slices.Equal(admission.Profile.RequiredSignals, []string{"status", "captcha"}) {
			t.Fatal("phone and verified-email selections did not compose", action, err)
		}
	}
}

func TestPhonePasswordSigninCaptchaRejectsMismatchedUse(t *testing.T) {
	for _, scenario := range []string{"tenant", "operation", "command", "preauth", "anonymous-flow", "challenge", "fingerprint", "subject", "authenticated", "policy", "zero"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			p, err := phoneSigninCaptchaPolicy(t).WithPhonePasswordSigninCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "policy" {
				state := *p.state
				state.version++
				p = Policy{state: &state}
			}
			e := phoneSigninCaptchaEvaluator(t, p, &now)
			r, flow := phoneSigninCaptchaRequest(), phoneSigninCaptchaFlow(t)
			f, _ := flow.Bindings()
			consumer := r.Context.Attempt
			switch scenario {
			case "tenant":
				f.Tenant = "foreign"
			case "operation":
				f.Operation = "identity.password.signin"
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
			got, err := e.EvaluatePhoneSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
			if err == nil && got.Decision.Action != Deny || got.Decision.Action == Allow {
				t.Fatal("mismatched CAPTCHA use admitted phone signin", err)
			}
		})
	}
}

func TestPhonePasswordSigninCaptchaNeverFallsBackOrRenewsExpiry(t *testing.T) {
	for _, scenario := range []string{"unavailable", "panic", "expired", "late"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			p, err := testPolicy(t).WithPhonePasswordSigninCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			generic := cleanSource("captcha")
			generic.Read = func(context.Context, Context) (Signal, error) {
				t.Fatal("selected phone signin used a generic CAPTCHA reader")
				return Signal{}, nil
			}
			e := phoneSigninCaptchaEvaluator(t, p, &now, cleanSource("status"), generic)
			r, flow := phoneSigninCaptchaRequest(), phoneSigninCaptchaFlow(t)
			f, _ := flow.Bindings()
			use := signupCaptchaUse(t, f, r.Context.Attempt, now)
			if scenario == "expired" {
				now = use.Prepared().ExpiresAt
			}
			got, err := e.EvaluatePhoneSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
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
				t.Fatal("unavailable, expired or late CAPTCHA admitted phone signin", err)
			}
		})
	}
}

func TestPhonePasswordSigninCaptchaRejectsUnsupportedEntryBeforeWork(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	p, err := phoneSigninCaptchaPolicy(t).WithPhonePasswordSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	e := phoneSigninCaptchaEvaluator(t, p, &now)
	for _, scenario := range []string{"email", "username", "phone-otp", "mfa", "phase", "flow", "tenant", "subject", "nil-reader", "nil-context", "cancelled", "zero-evaluator"} {
		t.Run(scenario, func(t *testing.T) {
			r, flow := phoneSigninCaptchaRequest(), phoneSigninCaptchaFlow(t)
			f, _ := flow.Bindings()
			ctx := t.Context()
			current := e
			reader := func(context.Context, Context) (CaptchaEvidenceUse, error) {
				t.Fatal("unsupported phone signin entry consulted scoped CAPTCHA")
				return CaptchaEvidenceUse{}, nil
			}
			switch scenario {
			case "email":
				r.Context.Operation = "identity.password.signin"
			case "username":
				r.Context.Operation = "identity.username.signin"
			case "phone-otp":
				r.Context.Operation = "identity.phone.signin"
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
			if _, err := current.EvaluatePhoneSigninWithCaptcha(ctx, r, flow, reader); err == nil {
				t.Fatal("unsupported phone signin entry accepted")
			}
		})
	}
}

func TestPhonePasswordSigninCaptchaPreservesOtherMandatorySignals(t *testing.T) {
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
			p, err := phoneSigninCaptchaPolicy(t).WithPhonePasswordSigninCaptcha()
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
			r, flow := phoneSigninCaptchaRequest(), phoneSigninCaptchaFlow(t)
			f, _ := flow.Bindings()
			use := signupCaptchaUse(t, f, r.Context.Attempt, now)
			got, err := e.EvaluatePhoneSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
			if err != nil || got.Decision.Action != scenario.want {
				t.Fatal("phone signin CAPTCHA replaced another mandatory signal", err)
			}
			if scenario.state == SignalThrottle && got.Decision.RetryAfter != time.Second {
				t.Fatal("phone signin CAPTCHA changed mandatory retry-after")
			}
		})
	}
}
