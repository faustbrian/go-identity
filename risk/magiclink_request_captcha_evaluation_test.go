package risk

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestMagicLinkRequestCaptchaSelectsOnlyCanonicalRequest(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	config := testPolicyConfig()
	for i := range config.Profiles {
		config.Profiles[i].RequiredSignals = []string{"status"}
	}
	base, err := NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := base.WithMagicLinkRequestCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	if repeated, err := selected.WithMagicLinkRequestCaptcha(); err != nil || repeated != selected {
		t.Fatal("repeated selection changed the immutable policy", err)
	}
	request := signupCaptchaRequest()
	request.Context.Operation = "identity.magic-link.request"
	original, err := base.Admit(request.Context.Operation)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := selected.Admit(request.Context.Operation)
	if err != nil || !slices.Equal(admission.Profile.RequiredSignals, []string{"status", "captcha"}) ||
		!slices.Equal(admission.Profile.Dimensions, original.Profile.Dimensions) || admission.Profile.Phase != original.Profile.Phase ||
		admission.PolicyVersion != original.PolicyVersion || slices.Contains(original.Profile.RequiredSignals, "captcha") {
		t.Fatal("MagicLink selection changed the original policy or counter scope", err)
	}
	evaluator, err := NewEvaluator(EvaluatorConfig{Policy: selected, Clock: func() time.Time { return now }, Timeout: time.Second, Sources: []Source{cleanSource("status")}})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Deny {
		t.Fatal("ordinary evaluation bypassed selected MagicLink CAPTCHA", err)
	}
	flow := signupCaptchaFlow()
	flow.Operation = request.Context.Operation
	use := signupCaptchaUse(t, flow, request.Context.Attempt, now)
	reader := func(call context.Context, c Context) (CaptchaEvidenceUse, error) {
		if _, bounded := call.Deadline(); !bounded || c.Tenant != request.Context.Tenant || c.Operation != request.Context.Operation || c.Attempt != request.Context.Attempt {
			t.Fatal("MagicLink reader lost the bounded consuming command")
		}
		return use, nil
	}
	result, err := evaluator.EvaluateMagicLinkRequestWithCaptcha(t.Context(), request, identity.CommandID(request.Context.Attempt), reader)
	if err != nil || result.Decision.Action != Allow || result.PolicyVersion != original.PolicyVersion {
		t.Fatal("selected MagicLink request rejected authenticated use", err)
	}
	if result.provenance == nil || result.provenance.owner != evaluator.state || result.provenance.protectedProviders {
		t.Fatal("MagicLink evaluation lost canonical non-issuing provenance")
	}
	prepared := use.Prepared()
	signal := result.provenance.signals[1]
	if signal.ObservedAt != prepared.Original.PreparedAt || signal.ExpiresAt != prepared.ExpiresAt {
		t.Fatal("MagicLink evaluation renewed original signed evidence dates")
	}
	for _, operation := range []Action{"identity.magic-link.consume", "identity.password.reset-request", "identity.password.signup"} {
		request.Context.Operation = operation
		if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Allow {
			t.Fatal("MagicLink request selection changed another operation", err)
		}
	}
}

func TestMagicLinkRequestCaptchaRequiresSelectionAndRetainsLegacyDefault(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	config := evaluatorConfig(t)
	config.Clock = func() time.Time { return now }
	legacyCalls := 0
	config.Sources[1].Read = func(_ context.Context, c Context) (Signal, error) {
		legacyCalls++
		return testSignal(c, "captcha", SignalClean), nil
	}
	evaluator, err := NewEvaluator(config)
	if err != nil {
		t.Fatal(err)
	}
	request := signupCaptchaRequest()
	request.Context.Operation = "identity.magic-link.request"
	if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Allow || legacyCalls != 1 {
		t.Fatal("unselected MagicLink changed its legacy CAPTCHA source", err)
	}
	reader := func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("unselected MagicLink accessed owned evidence")
		return CaptchaEvidenceUse{}, nil
	}
	if result, err := evaluator.EvaluateMagicLinkRequestWithCaptcha(t.Context(), request, identity.CommandID(request.Context.Attempt), reader); !errors.Is(err, ErrInvalidAction) || result.Decision.Action == Allow {
		t.Fatal("unselected MagicLink admitted the owned evidence path", err)
	}
	config.Policy, err = config.Policy.WithMagicLinkRequestCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err = NewEvaluator(config)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Deny || legacyCalls != 1 {
		t.Fatal("selected MagicLink fell back to the legacy source", err)
	}
	request.Context.Operation = "identity.magic-link.consume"
	if result, err := evaluator.EvaluateMagicLinkRequestWithCaptcha(t.Context(), request, identity.CommandID(request.Context.Attempt), reader); !errors.Is(err, ErrInvalidAction) || result.Decision.Action == Allow {
		t.Fatal("MagicLink request evaluator admitted consumption", err)
	}
}

func TestMagicLinkRequestCaptchaRetainsOrdinaryDenyAndRedactsUnavailableUse(t *testing.T) {
	for _, scenario := range []string{"ordinary-deny", "missing-use", "unavailable-use"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			config := evaluatorConfig(t)
			var err error
			config.Policy, err = config.Policy.WithMagicLinkRequestCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			config.Clock = func() time.Time { return now }
			if scenario == "ordinary-deny" {
				config.Sources[0].Read = func(_ context.Context, c Context) (Signal, error) {
					return testSignal(c, "status", SignalDeny), nil
				}
			}
			config.Sources[1].Read = func(context.Context, Context) (Signal, error) {
				t.Fatal("selected MagicLink used a generic CAPTCHA source")
				return Signal{}, nil
			}
			evaluator, err := NewEvaluator(config)
			if err != nil {
				t.Fatal(err)
			}
			request := signupCaptchaRequest()
			request.Context.Operation = "identity.magic-link.request"
			flow := signupCaptchaFlow()
			flow.Operation = request.Context.Operation
			use := signupCaptchaUse(t, flow, request.Context.Attempt, now)
			result, err := evaluator.EvaluateMagicLinkRequestWithCaptcha(t.Context(), request, identity.CommandID(request.Context.Attempt), func(context.Context, Context) (CaptchaEvidenceUse, error) {
				if scenario == "ordinary-deny" {
					t.Fatal("ordinary denial accessed expensive CAPTCHA evidence")
				}
				if scenario == "missing-use" {
					return CaptchaEvidenceUse{}, nil
				}
				return use, errors.New("private provider detail")
			})
			if result.Decision.Action == Allow || err != nil && strings.Contains(err.Error(), "private provider detail") {
				t.Fatal("MagicLink lost denial or disclosed reader detail", err)
			}
			if scenario == "missing-use" && !errors.Is(err, ErrInvalidSignal) || scenario != "missing-use" && err != nil {
				t.Fatal("MagicLink changed the existing evidence failure contract", err)
			}
			if scenario != "missing-use" && result.Decision.Action != Deny {
				t.Fatal("MagicLink changed the existing unavailable or ordinary denial decision")
			}
		})
	}
}

func TestMagicLinkRequestCaptchaScopesVelocityPerAttempt(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	config := testPolicyConfig()
	for i := range config.Profiles {
		config.Profiles[i].RequiredSignals = []string{"status"}
	}
	base, err := NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := base.WithMagicLinkRequestCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err := NewEvaluator(EvaluatorConfig{Policy: selected, Clock: func() time.Time { return now }, Timeout: time.Second, Sources: []Source{cleanSource("status")}})
	if err != nil {
		t.Fatal(err)
	}
	request := signupCaptchaRequest()
	request.Context.Operation = "identity.magic-link.request"
	flow := signupCaptchaFlow()
	flow.Operation = request.Context.Operation
	consumer := identity.CommandID(request.Context.Attempt)
	attempt, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request.Context.Attempt = string(attempt)
	if request.Attribution != nil {
		attribution := *request.Attribution
		attribution.SubjectID = string(attempt)
		request.Attribution = &attribution
	}
	use := signupCaptchaUse(t, flow, string(consumer), now)
	result, err := evaluator.EvaluateMagicLinkRequestWithCaptcha(t.Context(), request, consumer, func(_ context.Context, c Context) (CaptchaEvidenceUse, error) {
		if c.Attempt != string(attempt) {
			t.Fatal("reader lost the attempt scope")
		}
		return use, nil
	})
	if err != nil || result.Decision.Action != Allow {
		t.Fatal("consumer use under a distinct attempt scope did not allow", err)
	}
	attemptUse := signupCaptchaUse(t, flow, string(attempt), now)
	if result, err := evaluator.EvaluateMagicLinkRequestWithCaptcha(t.Context(), request, consumer, func(context.Context, Context) (CaptchaEvidenceUse, error) { return attemptUse, nil }); err == nil && result.Decision.Action == Allow {
		t.Fatal("use naming the attempt instead of the consuming command allowed")
	}
	if _, err := evaluator.EvaluateMagicLinkRequestWithCaptcha(t.Context(), request, "", func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil }); err == nil {
		t.Fatal("missing consumer accepted")
	}
}
