package risk

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestPasswordResetRequestCaptchaRequiresExactAuthenticatedUse(t *testing.T) {
	cfg := testPolicyConfig()
	for i := range cfg.Profiles {
		cfg.Profiles[i].RequiredSignals = []string{"status"}
	}
	base, err := NewPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := base.WithPasswordResetRequestCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	now := testContext().Now.Add(time.Second)
	e, err := NewEvaluator(EvaluatorConfig{Policy: selected, Clock: func() time.Time { return now }, Timeout: time.Second,
		Sources: []Source{cleanSource("status")}})
	if err != nil {
		t.Fatal(err)
	}
	r := signupCaptchaRequest()
	r.Context.Operation = "identity.password.reset-request"
	c := signupCaptchaFlow()
	c.Operation = r.Context.Operation
	use := signupCaptchaUse(t, c, r.Context.Attempt, now)
	read := func(ctx context.Context, binding Context) (CaptchaEvidenceUse, error) {
		if _, ok := ctx.Deadline(); !ok || binding.Operation != r.Context.Operation || binding.Attempt != r.Context.Attempt {
			t.Fatal("scoped CAPTCHA reader lost its protected call context")
		}
		return use, nil
	}
	unselected, err := NewEvaluator(EvaluatorConfig{Policy: base, Clock: func() time.Time { return now }, Timeout: time.Second,
		Sources: []Source{cleanSource("status")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unselected.EvaluateResetRequestWithCaptcha(t.Context(), r, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("unselected reset consulted the CAPTCHA reader")
		return CaptchaEvidenceUse{}, nil
	}); err == nil {
		t.Fatal("ordinary policy accepted the opt-in evaluator entry point")
	}
	got, err := e.Evaluate(t.Context(), r)
	if err != nil || got.Decision.Action != Deny {
		t.Fatal("ordinary evaluation allowed selected reset without its evidence", err)
	}
	got, err = e.EvaluateResetRequestWithCaptcha(t.Context(), r, read)
	if err != nil || got.Decision.Action != Allow {
		t.Fatal("selected reset did not evaluate its genuine retained evidence", err)
	}
	wrong := signupCaptchaUse(t, signupCaptchaFlow(), r.Context.Attempt, now)
	got, err = e.EvaluateResetRequestWithCaptcha(t.Context(), r, func(context.Context, Context) (CaptchaEvidenceUse, error) { return wrong, nil })
	if got.Decision.Action == Allow || err == nil && got.Decision.Action != Deny {
		t.Fatal("reset accepted evidence from a different selected operation", err)
	}
	got, err = e.EvaluateResetRequestWithCaptcha(t.Context(), r, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		return CaptchaEvidenceUse{}, ErrEvidenceUnavailable
	})
	if err != nil || got.Decision.Action != Deny {
		t.Fatal("provider evidence unavailability did not deny reset", err)
	}
	for _, operation := range []Action{"identity.password.signup", "identity.password.signin", "identity.password.reset-complete"} {
		before, err := base.Admit(operation)
		if err != nil {
			t.Fatal(err)
		}
		after, err := selected.Admit(operation)
		if err != nil || before.PolicyVersion != after.PolicyVersion || !slices.Equal(before.Profile.RequiredSignals, after.Profile.RequiredSignals) {
			t.Fatal("reset initiation selection changed another operation", operation, err)
		}
	}
	for i := range cfg.Profiles {
		cfg.Profiles[i].RequiredSignals = []string{"status", "captcha"}
	}
	base, err = NewPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	selected, err = base.WithPasswordResetRequestCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	source := cleanSource("captcha")
	source.Read = func(context.Context, Context) (Signal, error) {
		t.Fatal("selected reset fell back to the generic CAPTCHA reader")
		return Signal{}, nil
	}
	e, err = NewEvaluator(EvaluatorConfig{Policy: selected, Clock: func() time.Time { return now }, Timeout: time.Second,
		Sources: []Source{cleanSource("status"), source}})
	if err != nil {
		t.Fatal(err)
	}
	got, err = e.Evaluate(t.Context(), r)
	if err != nil || got.Decision.Action != Deny {
		t.Fatal("generic CAPTCHA source was accepted for selected reset", err)
	}
}
