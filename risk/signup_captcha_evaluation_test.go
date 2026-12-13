package risk

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
)

const signupCaptchaConsumer = "AgICAgICAgICAgICAgICAg"

func TestScopedPasswordSignupCaptchaUsesOnlyAuthenticatedEvidence(t *testing.T) {
	ctx := context.Background()
	now := testContext().Now.Add(time.Second)
	cfg := testPolicyConfig()
	for i := range cfg.Profiles {
		cfg.Profiles[i].RequiredSignals = []string{"status"}
	}
	base, err := NewPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := base.WithPasswordSignupCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEvaluator(EvaluatorConfig{Policy: selected, Clock: func() time.Time { return now }, Timeout: time.Second, Sources: []Source{cleanSource("status")}})
	if err != nil {
		t.Fatal("selected signup must not need a second CAPTCHA reader", err)
	}
	request := signupCaptchaRequest()
	got, err := e.Evaluate(ctx, request)
	if err != nil || got.Decision.Action != Deny {
		t.Fatalf("selected signup without authenticated use did not deny: %v", err)
	}
	use := signupCaptchaUse(t, signupCaptchaFlow(), signupCaptchaConsumer, now)
	got, err = e.EvaluateSignupWithCaptcha(ctx, request, func(call context.Context, c Context) (CaptchaEvidenceUse, error) {
		if _, bounded := call.Deadline(); !bounded || c.Operation != request.Context.Operation {
			t.Fatal("signed use lost bounds or scope")
		}
		return use, nil
	})
	if err != nil || got.Decision.Action != Allow {
		t.Fatalf("selected signup with authentic use did not allow: %v", err)
	}
	signup, _ := selected.Admit(request.Context.Operation)
	before, _ := base.Admit(request.Context.Operation)
	if !slices.Equal(signup.Profile.RequiredSignals, []string{"status", "captcha"}) || !slices.Equal(signup.Profile.Dimensions, before.Profile.Dimensions) || signup.Profile.Phase != before.Profile.Phase || signup.PolicyVersion != before.PolicyVersion || slices.Contains(before.Profile.RequiredSignals, "captcha") {
		t.Fatal("CAPTCHA selection changed original policy or counter identity")
	}
	material := [32]byte{0x31}
	key, err := NewCounterDigestKey(7, material[:])
	if err != nil {
		t.Fatal(err)
	}
	var baseline string
	for i, policy := range []Policy{base, selected} {
		counter, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: policy, Keys: []CounterDigestKey{key}, Store: counterStoreFunc(func(context.Context, CounterCommand) (CounterResult, error) {
			t.Fatal("preparing a scope accessed the counter store")
			return CounterResult{}, nil
		}), Clock: func() time.Time { return now }, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		command, err := counter.Prepare(request.Context, counterSubject(), BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			baseline = command.Bindings().Fingerprint
		} else if command.Bindings().Fingerprint != baseline {
			t.Fatal("enabling CAPTCHA reset the existing signup counter identity")
		}
	}
	request.Context.Operation = "identity.password.signin"
	got, err = e.Evaluate(ctx, request)
	if err != nil || got.Decision.Action != Allow {
		t.Fatalf("signup-only CAPTCHA changed password signin admission: %v", err)
	}
}

func TestScopedPasswordSignupCaptchaCannotFallBackToLegacyReader(t *testing.T) {
	selected, err := testPolicy(t).WithPasswordSignupCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	called := 0
	captcha := cleanSource("captcha")
	read := captcha.Read
	captcha.Read = func(ctx context.Context, c Context) (Signal, error) {
		called++
		return read(ctx, c)
	}
	e, err := NewEvaluator(EvaluatorConfig{Policy: selected, Clock: func() time.Time { return testContext().Now }, Timeout: time.Second, Sources: []Source{cleanSource("status"), captcha}})
	if err != nil {
		t.Fatal(err)
	}
	request := signupCaptchaRequest()
	got, err := e.Evaluate(context.Background(), request)
	if err != nil || got.Decision.Action != Deny || called != 0 {
		t.Fatal("signup used a legacy CAPTCHA source", err)
	}
	request.Context.Operation = "identity.password.signin"
	got, err = e.Evaluate(context.Background(), request)
	if err != nil || got.Decision.Action != Allow || called != 1 {
		t.Fatal("signin lost its selected legacy CAPTCHA source", err)
	}
}

func TestScopedUsernameSignupCaptchaSelectsExactAnonymousUse(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	config := testPolicyConfig()
	for i := range config.Profiles {
		config.Profiles[i].RequiredSignals = []string{"status"}
	}
	base, err := NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := base.WithUsernameSignupCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	if repeated, err := selected.WithUsernameSignupCaptcha(); err != nil || repeated != selected {
		t.Fatal("username CAPTCHA selection did not preserve the exact selected policy", err)
	}
	request := signupCaptchaRequest()
	request.Context.Operation = "identity.username.signup"
	admission, err := selected.Admit(request.Context.Operation)
	original, originalErr := base.Admit(request.Context.Operation)
	if err != nil || originalErr != nil || !slices.Equal(admission.Profile.RequiredSignals, []string{"status", "captcha"}) ||
		!slices.Equal(admission.Profile.Dimensions, original.Profile.Dimensions) || admission.Profile.Phase != original.Profile.Phase ||
		admission.PolicyVersion != original.PolicyVersion || slices.Contains(original.Profile.RequiredSignals, "captcha") {
		t.Fatal("username CAPTCHA changed original policy or counter identity")
	}
	evaluator, err := NewEvaluator(EvaluatorConfig{Policy: selected, Clock: func() time.Time { return now }, Timeout: time.Second, Sources: []Source{cleanSource("status")}})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Deny {
		t.Fatal("ordinary username signup bypassed the selected evidence requirement", err)
	}
	flow := signupCaptchaFlow()
	flow.Operation = request.Context.Operation
	use := signupCaptchaUse(t, flow, signupCaptchaConsumer, now)
	reader := func(call context.Context, c Context) (CaptchaEvidenceUse, error) {
		if _, bounded := call.Deadline(); !bounded || c.Operation != request.Context.Operation || c.Attempt != signupCaptchaConsumer {
			t.Fatal("scoped use lost original username signup command or bound")
		}
		return use, nil
	}
	if result, err := evaluator.EvaluateUsernameSignupWithCaptcha(t.Context(), request, reader); err != nil || result.Decision.Action != Allow {
		t.Fatal("selected username signup rejected authenticated use", err)
	}
	emailUse := signupCaptchaUse(t, signupCaptchaFlow(), signupCaptchaConsumer, now)
	if result, err := evaluator.EvaluateUsernameSignupWithCaptcha(t.Context(), request, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		return emailUse, nil
	}); !errors.Is(err, ErrInvalidSignal) || result.Decision.Action == Allow {
		t.Fatal("email CAPTCHA evidence did not fail as foreign username signup scope", err)
	}
	if _, err := evaluator.EvaluateSignupWithCaptcha(t.Context(), request, reader); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("ordinary email entry accepted the username action", err)
	}
	request.Context.Operation = "identity.password.signup"
	if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Allow {
		t.Fatal("selecting username CAPTCHA changed ordinary email signup", err)
	}
}

func signupCaptchaFlow() FlowContextInput {
	f := captchaFlowInput()
	f.Operation = "identity.password.signup"
	return f
}

func signupCaptchaUse(t *testing.T, f FlowContextInput, consumer string, now time.Time) CaptchaEvidenceUse {
	t.Helper()
	c, original, record := captchaNativeFixture(t, f)
	c.Clock = func() time.Time { return now }
	issuer, err := NewCaptchaEvidenceIssuer(c)
	if err != nil {
		t.Fatal(err)
	}
	issue, err := issuer.RestoreCaptchaIssue(original)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := NewFlowContext(f)
	if err != nil {
		t.Fatal(err)
	}
	use, err := issuer.PrecheckUse(context.Background(), issue, CaptchaEvidenceUseRequest{CommandID: consumer, Actor: "consumer", Flow: flow, Reference: record.Reference}, record)
	if err != nil {
		t.Fatal(err)
	}
	return use
}

func signupCaptchaConfig(t *testing.T, now *time.Time) EvaluatorConfig {
	t.Helper()
	p := passwordPolicy(t)
	hibp := Source{Name: "hibp", Timeout: time.Second, Read: func(ctx context.Context, c Context) (Signal, error) {
		return p.PasswordSignal(ctx, c, PasswordObservation{ObservedAt: c.Now.Add(-time.Hour), ValidUntil: c.Now.Add(23 * time.Hour), CheckedAt: c.Now})
	}}
	captcha := cleanSource("captcha")
	captcha.Read = func(context.Context, Context) (Signal, error) {
		t.Fatal("signup evidence fell back to configured captcha reader")
		return Signal{}, nil
	}
	return EvaluatorConfig{Policy: p, Clock: func() time.Time { return *now }, Timeout: 5 * time.Second, Sources: []Source{cleanSource("status"), captcha, hibp}}
}

func signupCaptchaRequest() EvaluateRequest {
	c := testContext()
	c.Operation, c.Attempt = "identity.password.signup", signupCaptchaConsumer
	return EvaluateRequest{Context: c, Phase: NonIssuing}
}

func TestEvaluateSignupWithCaptchaPreservesOwnedScopeDatesSourcesAndProvenance(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	use := signupCaptchaUse(t, signupCaptchaFlow(), signupCaptchaConsumer, now)
	cfg := signupCaptchaConfig(t, &now)
	var order []string
	for _, i := range []int{0, 2} {
		source := cfg.Sources[i]
		cfg.Sources[i].Read = func(ctx context.Context, c Context) (Signal, error) {
			order = append(order, source.Name)
			return source.Read(ctx, c)
		}
	}
	e, err := NewEvaluator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := signupCaptchaRequest()
	got, err := e.EvaluateSignupWithCaptcha(context.Background(), r, func(ctx context.Context, c Context) (CaptchaEvidenceUse, error) {
		order = append(order, "owned-captcha")
		deadline, bounded := ctx.Deadline()
		if !bounded || time.Until(deadline) > cfg.Sources[1].Timeout || c.Tenant != r.Context.Tenant || c.Operation != r.Context.Operation || c.Attempt != r.Context.Attempt || c.Now != now {
			t.Fatal("owned reader lost bounded trusted evaluation context")
		}
		return use, nil
	})
	if err != nil || got.Decision.Action != Allow || got.PolicyVersion != 3 || !slices.Equal(order, []string{"status", "owned-captcha", "hibp"}) {
		t.Fatal("signup mandatory sources did not allow", err, order)
	}
	if got.provenance == nil || got.provenance.owner != e.state || got.provenance.protectedProviders || len(got.provenance.signals) != 3 {
		t.Fatal("owned evaluator provenance missing")
	}
	s := got.provenance.signals[1]
	p := use.Prepared()
	if s.Name != "captcha" || s.State != SignalClean || s.Trust != ServerVerified || s.Tenant != r.Context.Tenant || s.Operation != r.Context.Operation || s.Attempt != r.Context.Attempt || s.ObservedAt != p.Original.PreparedAt || s.ExpiresAt != p.ExpiresAt {
		t.Fatal("captcha scope or original signed interval changed")
	}
}

func TestEvaluateSignupWithCaptchaRejectsForeignUseAndCurrentPolicy(t *testing.T) {
	for _, scenario := range []string{"tenant", "operation", "command", "subject", "authenticated", "policy"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			flow, consumer := signupCaptchaFlow(), signupCaptchaConsumer
			switch scenario {
			case "tenant":
				flow.Tenant = "foreign"
			case "operation":
				flow.Operation = "identity.password.signin"
			case "command":
				consumer = "AwMDAwMDAwMDAwMDAwMDAw"
			case "subject":
				flow.AnonymousFlow, flow.Subject = "", "user"
			case "authenticated":
				flow.Kind, flow.AnonymousFlow, flow.Subject, flow.PreAuthTransaction, flow.Session = FlowAuthenticated, "", "user", "", "session"
			}
			use := signupCaptchaUse(t, flow, consumer, now)
			cfg := signupCaptchaConfig(t, &now)
			if scenario == "policy" {
				pc := testPolicyConfig()
				pc.Version++
				pc.HIBP = HIBPPolicy{CacheTTL: 24 * time.Hour, Operations: []Action{"identity.password.signup"}}
				var err error
				cfg.Policy, err = NewPolicy(pc)
				if err != nil {
					t.Fatal(err)
				}
			}
			e, err := NewEvaluator(cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.EvaluateSignupWithCaptcha(context.Background(), signupCaptchaRequest(), func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
			if err == nil || got.Decision.Action != "" || got.provenance != nil {
				t.Fatal("foreign owned use produced evaluation", err)
			}
		})
	}
}

func TestEvaluateSignupWithCaptchaUnavailableNeverFallsBack(t *testing.T) {
	for _, scenario := range []string{"zero", "nil", "error", "panic", "expired", "late", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			use := signupCaptchaUse(t, signupCaptchaFlow(), signupCaptchaConsumer, now)
			e, err := NewEvaluator(signupCaptchaConfig(t, &now))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			read := func(context.Context, Context) (CaptchaEvidenceUse, error) {
				switch scenario {
				case "zero":
					return CaptchaEvidenceUse{}, nil
				case "error":
					return use, errors.New("private reader failure")
				case "panic":
					panic("private reader failure")
				case "expired":
					now = use.Prepared().ExpiresAt
				case "late":
					now = now.Add(time.Second)
				case "cancelled":
					cancel()
				}
				return use, nil
			}
			if scenario == "nil" {
				read = nil
			}
			got, err := e.EvaluateSignupWithCaptcha(ctx, signupCaptchaRequest(), read)
			if got.Decision.Action == Allow || (err == nil && got.Decision.Action != Deny) {
				t.Fatal("unavailable captcha admitted signup", err)
			}
			if scenario == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal("parent cancellation lost", err)
			}
		})
	}
}

func TestEvaluateSignupWithCaptchaKeepsHardDenyHIBPAndOriginalExpiry(t *testing.T) {
	for _, scenario := range []string{"deny", "deny-expensive", "hibp-breached", "hibp-unavailable", "expires-during-hibp"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			use := signupCaptchaUse(t, signupCaptchaFlow(), signupCaptchaConsumer, now)
			if scenario == "expires-during-hibp" {
				now = use.Prepared().ExpiresAt.Add(-time.Second)
			}
			cfg := signupCaptchaConfig(t, &now)
			if scenario == "deny" || scenario == "deny-expensive" {
				cfg.Sources[0].Read = func(_ context.Context, c Context) (Signal, error) { return testSignal(c, "status", SignalDeny), nil }
				cfg.Sources[1].Expensive = scenario == "deny-expensive"
			}
			originalHIBP := cfg.Sources[2].Read
			cfg.Sources[2].Timeout = 2 * time.Second
			cfg.Sources[2].Read = func(ctx context.Context, c Context) (Signal, error) {
				if scenario == "expires-during-hibp" {
					now = use.Prepared().ExpiresAt
				}
				s, err := originalHIBP(ctx, c)
				if scenario == "hibp-breached" {
					s.State, s.BreachCount = SignalPositive, 1
				}
				if scenario == "hibp-unavailable" {
					err = errors.New("provider unavailable")
				}
				return s, err
			}
			e, err := NewEvaluator(cfg)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			got, err := e.EvaluateSignupWithCaptcha(context.Background(), signupCaptchaRequest(), func(context.Context, Context) (CaptchaEvidenceUse, error) { calls++; return use, nil })
			if scenario == "expires-during-hibp" {
				if !errors.Is(err, ErrInvalidSignal) || got.Decision.Action != "" {
					t.Fatal("later source renewed original captcha expiry", err)
				}
				return
			}
			wantCalls := 1
			if scenario == "deny-expensive" {
				wantCalls = 0
			}
			if err != nil || got.Decision.Action != Deny || calls != wantCalls {
				t.Fatal("source denial or mandatory HIBP weakened", err)
			}
		})
	}
}

func TestEvaluateSignupWithCaptchaRejectsOtherOperationsPhasesAndMissingPolicySlotBeforeWork(t *testing.T) {
	for _, scenario := range []string{"signin", "closed", "issuing", "missing-slot"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now
			cfg := evaluatorConfig(t)
			if scenario == "missing-slot" {
				pc := testPolicyConfig()
				pc.Profiles[0].RequiredSignals = []string{"status"}
				cfg.Policy, _ = NewPolicy(pc)
			}
			cfg.Clock = func() time.Time { t.Fatal("invalid signup mode reached clock"); return now }
			e, err := NewEvaluator(cfg)
			if err != nil {
				t.Fatal(err)
			}
			r := signupCaptchaRequest()
			switch scenario {
			case "signin":
				r.Context.Operation = "identity.password.signin"
			case "closed":
				r.Context.Operation = "identity.account.access-token"
			case "issuing":
				r.Phase = PhoneResetInitiation
			}
			got, err := e.EvaluateSignupWithCaptcha(context.Background(), r, func(context.Context, Context) (CaptchaEvidenceUse, error) {
				t.Fatal("invalid signup mode read evidence")
				return CaptchaEvidenceUse{}, nil
			})
			if err == nil || got.Decision.Action != "" {
				t.Fatal("unsupported signup evaluation admitted", err)
			}
		})
	}
}

func TestEvaluateSignupWithCaptchaRetainsCounterBeforeReadAndFailedReadOutcome(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	var order []string
	cfg := countedConfig(t, &now, counterStoreFunc(func(_ context.Context, c CounterCommand) (CounterResult, error) {
		order = append(order, "counter")
		return NewCounterResult(c, CounterCommitted, snapshotFor(c, 1))
	}))
	cfg.Sources[1].Read = func(context.Context, Context) (Signal, error) {
		t.Fatal("configured captcha fallback")
		return Signal{}, nil
	}
	e, err := NewEvaluator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := signupCaptchaRequest()
	r.Subject = counterSubject()
	got, err := e.EvaluateSignupWithCaptcha(context.Background(), r, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		order = append(order, "owned-captcha")
		return CaptchaEvidenceUse{}, errors.New("unavailable")
	})
	if err != nil || got.Decision.Action != Deny || got.counter == nil || got.counter.Outcome != CounterCommitted || !slices.Equal(order, []string{"counter", "owned-captcha"}) {
		t.Fatal("failed read lost or reordered counted attempt", err, order)
	}
}

func TestEvaluateSignupWithCaptchaRetainsCanonicalAuditAndLegacyReader(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	r := auditRequest(t)
	r.Context.Operation = "identity.password.signup"
	flow := signupCaptchaFlow()
	flow.Tenant = r.Context.Tenant
	use := signupCaptchaUse(t, flow, r.Context.Attempt, now)
	records := 0
	cfg := auditedConfig(t, &now, func(_ context.Context, record audit.Record) (audit.AppendResult, error) {
		records++
		if record.Context().TenantID() != r.Context.Tenant || record.Subject().ID() != r.Context.Attempt {
			t.Fatal("audit scope changed")
		}
		return audit.AppendResult{RecordID: record.ID(), Status: audit.AppendAccepted}, nil
	})
	legacyCalls := 0
	cfg.Sources[1].Read = func(_ context.Context, c Context) (Signal, error) {
		legacyCalls++
		return testSignal(c, "captcha", SignalDeny), nil
	}
	e, err := NewEvaluator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.EvaluateSignupWithCaptcha(context.Background(), r, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
	if err != nil || got.Decision.Action != Allow || records != 1 || legacyCalls != 0 || got.Audit.Outcome() != audit.AppendCommitted || got.provenance == nil || got.provenance.owner != e.state {
		t.Fatal("owned signup bypassed canonical audit/provenance", err)
	}
	legacy, err := e.Evaluate(context.Background(), r)
	if err != nil || legacy.Decision.Action != Deny || records != 2 || legacyCalls != 1 {
		t.Fatal("ordinary Evaluate stopped using its configured source", err)
	}
}
