package risk

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func signinCaptchaRequest() EvaluateRequest {
	r := signupCaptchaRequest()
	r.Context.Operation = "identity.password.signin"
	return r
}

func signinCaptchaFlow(t *testing.T) FlowContext {
	t.Helper()
	f := signupCaptchaFlow()
	f.Operation = "identity.password.signin"
	flow, err := NewFlowContext(f)
	if err != nil {
		t.Fatal(err)
	}
	return flow
}

func signinCaptchaEvaluator(t *testing.T, now *time.Time, selected bool) Evaluator {
	t.Helper()
	cfg := testPolicyConfig()
	for i := range cfg.Profiles {
		cfg.Profiles[i].RequiredSignals = []string{"status"}
	}
	p, err := NewPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if selected {
		p, err = p.WithPasswordSigninCaptcha()
		if err != nil {
			t.Fatal(err)
		}
	}
	e, err := NewEvaluator(EvaluatorConfig{Policy: p, Clock: func() time.Time { return *now }, Timeout: time.Second, Sources: []Source{cleanSource("status")}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPasswordSigninCaptchaRequiresExactAuthenticatedUse(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	e := signinCaptchaEvaluator(t, &now, true)
	r := signinCaptchaRequest()
	flow := signinCaptchaFlow(t)
	f, _ := flow.Bindings()
	use := signupCaptchaUse(t, f, r.Context.Attempt, now)
	got, err := e.Evaluate(t.Context(), r)
	if err != nil || got.Decision.Action != Deny {
		t.Fatal("selected signin without authenticated use did not deny", err)
	}
	got, err = e.EvaluateSigninWithCaptcha(t.Context(), r, flow, func(ctx context.Context, binding Context) (CaptchaEvidenceUse, error) {
		if _, ok := ctx.Deadline(); !ok || binding.Tenant != r.Context.Tenant || binding.Operation != r.Context.Operation || binding.Attempt != r.Context.Attempt {
			t.Fatal("signin CAPTCHA reader lost its bounded command scope")
		}
		return use, nil
	})
	if err != nil || got.Decision.Action != Allow || got.provenance == nil {
		t.Fatal("selected signin rejected authenticated same-flow use", err)
	}
	signal := got.provenance.signals[1]
	if signal.ObservedAt != use.Prepared().Original.PreparedAt || signal.ExpiresAt != use.Prepared().ExpiresAt {
		t.Fatal("signin evaluation renewed original signed evidence interval")
	}
	base := signinCaptchaEvaluator(t, &now, false)
	if _, err := base.EvaluateSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("unselected signin consulted scoped CAPTCHA")
		return use, nil
	}); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("ordinary policy accepted opt-in signin evaluator", err)
	}
	got, err = base.Evaluate(t.Context(), r)
	if err != nil || got.Decision.Action != Allow {
		t.Fatal("ordinary signin behavior changed", err)
	}
	for action := range canonicalOperations {
		before, beforeErr := base.state.policy.Admit(action)
		after, afterErr := e.state.policy.Admit(action)
		if beforeErr != nil || afterErr != nil || before.PolicyVersion != after.PolicyVersion || before.Preflight != after.Preflight || !slices.Equal(before.Profile.Dimensions, after.Profile.Dimensions) || before.Profile.Phase != after.Profile.Phase {
			t.Fatal("signin selection changed existing operation identity", action)
		}
		if action != r.Context.Operation && !slices.Equal(before.Profile.RequiredSignals, after.Profile.RequiredSignals) {
			t.Fatal("signin selection changed another operation's signals", action)
		}
	}
}

func TestPasswordSigninCaptchaRejectsMismatchedUse(t *testing.T) {
	for _, scenario := range []string{"tenant", "operation", "command", "preauth", "anonymous-flow", "challenge", "fingerprint", "subject", "authenticated", "policy", "zero"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			e := signinCaptchaEvaluator(t, &now, true)
			r := signinCaptchaRequest()
			flow := signinCaptchaFlow(t)
			f, _ := flow.Bindings()
			consumer := r.Context.Attempt
			switch scenario {
			case "tenant":
				f.Tenant = "foreign"
			case "operation":
				f.Operation = "identity.password.signup"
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
			if scenario == "policy" {
				pc := testPolicyConfig()
				pc.Version++
				for i := range pc.Profiles {
					pc.Profiles[i].RequiredSignals = []string{"status"}
				}
				p, err := NewPolicy(pc)
				if err != nil {
					t.Fatal(err)
				}
				p, err = p.WithPasswordSigninCaptcha()
				if err != nil {
					t.Fatal(err)
				}
				e, err = NewEvaluator(EvaluatorConfig{Policy: p, Clock: func() time.Time { return now }, Timeout: time.Second, Sources: []Source{cleanSource("status")}})
				if err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "zero" {
				use = CaptchaEvidenceUse{}
			}
			got, err := e.EvaluateSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
			if err == nil && got.Decision.Action != Deny || got.Decision.Action == Allow {
				t.Fatal("mismatched CAPTCHA use admitted signin", err)
			}
		})
	}
}

func TestPasswordSigninCaptchaNeverFallsBackOrRenewsExpiry(t *testing.T) {
	for _, scenario := range []string{"unavailable", "panic", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			e := signinCaptchaEvaluator(t, &now, true)
			r := signinCaptchaRequest()
			flow := signinCaptchaFlow(t)
			f, _ := flow.Bindings()
			use := signupCaptchaUse(t, f, r.Context.Attempt, now)
			if scenario == "expired" {
				now = use.Prepared().ExpiresAt
			}
			got, err := e.EvaluateSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
				switch scenario {
				case "unavailable":
					return use, ErrEvidenceUnavailable
				case "panic":
					panic("synthetic unavailable provider")
				}
				return use, nil
			})
			if err == nil && got.Decision.Action != Deny || got.Decision.Action == Allow {
				t.Fatal("unavailable or expired CAPTCHA admitted signin", err)
			}
		})
	}
}

func TestPasswordSigninCaptchaIgnoresGenericReaderAndKeepsHardDeny(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	p, err := testPolicy(t).WithPasswordSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	source := cleanSource("captcha")
	source.Read = func(context.Context, Context) (Signal, error) {
		t.Fatal("selected signin used generic CAPTCHA reader")
		return Signal{}, nil
	}
	status := cleanSource("status")
	for _, deny := range []bool{false, true} {
		status.Read = func(_ context.Context, c Context) (Signal, error) {
			state := SignalClean
			if deny {
				state = SignalDeny
			}
			return testSignal(c, "status", state), nil
		}
		e, err := NewEvaluator(EvaluatorConfig{Policy: p, Clock: func() time.Time { return now }, Timeout: time.Second, Sources: []Source{status, source}})
		if err != nil {
			t.Fatal(err)
		}
		r := signinCaptchaRequest()
		got, err := e.Evaluate(t.Context(), r)
		if err != nil || got.Decision.Action != Deny {
			t.Fatal("generic reader substituted for signin evidence", err)
		}
		flow := signinCaptchaFlow(t)
		f, _ := flow.Bindings()
		use := signupCaptchaUse(t, f, r.Context.Attempt, now)
		got, err = e.EvaluateSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
		want := Allow
		if deny {
			want = Deny
		}
		if err != nil || got.Decision.Action != want {
			t.Fatal("signin CAPTCHA replaced another source's hard deny", err)
		}
	}
}

func TestPasswordSigninCaptchaRejectsUnsupportedEntryBeforeWork(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	e := signinCaptchaEvaluator(t, &now, true)
	for _, scenario := range []string{"operation", "phase", "flow", "tenant", "subject"} {
		t.Run(scenario, func(t *testing.T) {
			r := signinCaptchaRequest()
			flow := signinCaptchaFlow(t)
			f, _ := flow.Bindings()
			switch scenario {
			case "operation":
				r.Context.Operation = "identity.password.signup"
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
			}
			if _, err := e.EvaluateSigninWithCaptcha(t.Context(), r, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
				t.Fatal("unsupported signin entry consulted scoped CAPTCHA")
				return CaptchaEvidenceUse{}, nil
			}); err == nil {
				t.Fatal("unsupported signin entry accepted")
			}
		})
	}
}
