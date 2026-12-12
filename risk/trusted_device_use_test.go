package risk

import (
	"context"
	"errors"
	"testing"
	"time"
)

func trustedDeviceProviderEvaluator(t *testing.T, clock func() time.Time, status Source) Evaluator {
	t.Helper()
	config := testPolicyConfig()
	config.Profiles[1].RequiredSignals = []string{"velocity", "status", "captcha"}
	policy, err := NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	velocity := cleanSource("velocity")
	velocity.Read = func(context.Context, Context) (Signal, error) {
		t.Fatal("trusted-device provider preparation accessed command-owned velocity")
		return Signal{}, nil
	}
	evaluator, err := NewEvaluator(EvaluatorConfig{
		Policy: policy, Clock: clock, Timeout: 5 * time.Second,
		Sources: []Source{velocity, status, cleanSource("captcha")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return evaluator
}

func TestTrustedDeviceUseRequiresFreshAttemptBoundProviderAdmission(t *testing.T) {
	now := testContext().Now
	status := cleanSource("status")
	blocked := false
	status.Read = func(_ context.Context, c Context) (Signal, error) {
		state := SignalClean
		if blocked {
			state = SignalDeny
		}
		signal := testSignal(c, "status", state)
		signal.ExpiresAt = c.Now.Add(time.Second)
		return signal, nil
	}
	evaluator := trustedDeviceProviderEvaluator(t, func() time.Time { return now }, status)
	scope := testContext()
	scope.Operation = "identity.mfa.trusted-device-use"
	result, err := evaluator.EvaluateProtectedProviders(t.Context(), EvaluateRequest{Context: scope, Phase: NonIssuing})
	if err != nil || result.Decision.Action != Allow {
		t.Fatal("fresh trusted-device provider facts cannot reach native reservation", err)
	}
	if err := evaluator.RequireProtectedProviderAdmission(t.Context(), result, scope); err != nil {
		t.Fatal("owned original provider admission rejected", err)
	}
	if err := evaluator.RequireAuthenticationAdmission(t.Context(), result, scope, Subject{}); !errors.Is(err, ErrInvalidAuthenticationAdmission) {
		t.Fatal("provider-only admission granted standalone session authority", err)
	}
	for _, change := range []struct {
		name   string
		mutate func(*Context)
	}{
		{"tenant", func(c *Context) { c.Tenant = "other-tenant" }},
		{"operation", func(c *Context) { c.Operation = "identity.mfa.totp-verify" }},
		{"attempt", func(c *Context) { c.Attempt = "other-attempt" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			foreign := scope
			change.mutate(&foreign)
			if err := evaluator.RequireProtectedProviderAdmission(t.Context(), result, foreign); !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
				t.Fatal("provider admission transferred to another scope", err)
			}
		})
	}
	forged := EvaluateResult{Decision: result.Decision, PolicyVersion: result.PolicyVersion}
	if err := evaluator.RequireProtectedProviderAdmission(t.Context(), forged, scope); !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
		t.Fatal("public decision substituted for owned provider observations", err)
	}

	blocked = true
	next := scope
	next.Attempt = "next-attempt"
	denied, err := evaluator.EvaluateProtectedProviders(t.Context(), EvaluateRequest{Context: next, Phase: NonIssuing})
	if err != nil || denied.Decision.Action != Deny {
		t.Fatal("next trusted-device attempt reused previous clean online status", err)
	}
	if err := evaluator.RequireProtectedProviderAdmission(t.Context(), denied, next); !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
		t.Fatal("current denied facts granted provider admission", err)
	}
	now = now.Add(time.Second)
	if err := evaluator.RequireProtectedProviderAdmission(t.Context(), result, scope); !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
		t.Fatal("original exclusive provider expiry was renewed", err)
	}
}

func TestTrustedDeviceUseRejectsMissingStaleAndForeignProviderFacts(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Signal)
		fail   bool
		want   error
	}{
		{name: "missing", mutate: func(s *Signal) { *s = Signal{} }, want: ErrInvalidSignal},
		{name: "unavailable", mutate: func(s *Signal) { s.State = SignalUnavailable }},
		{name: "provider error", fail: true},
		{name: "stale", mutate: func(s *Signal) { s.ExpiresAt = s.ObservedAt.Add(time.Second) }, want: ErrInvalidSignal},
		{name: "foreign tenant", mutate: func(s *Signal) { s.Tenant = "foreign-tenant" }, want: ErrInvalidSignal},
		{name: "foreign operation", mutate: func(s *Signal) { s.Operation = "identity.mfa.totp-verify" }, want: ErrInvalidSignal},
		{name: "foreign attempt", mutate: func(s *Signal) { s.Attempt = "foreign-attempt" }, want: ErrInvalidSignal},
		{name: "request hint", mutate: func(s *Signal) { s.Trust = RequestHint }},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := testContext().Now
			status := cleanSource("status")
			status.Read = func(_ context.Context, c Context) (Signal, error) {
				signal := testSignal(c, "status", SignalClean)
				if test.mutate != nil {
					test.mutate(&signal)
				}
				if test.fail {
					return signal, errors.New("provider unavailable")
				}
				return signal, nil
			}
			evaluator := trustedDeviceProviderEvaluator(t, func() time.Time { return now }, status)
			scope := testContext()
			scope.Operation = "identity.mfa.trusted-device-use"
			result, err := evaluator.EvaluateProtectedProviders(t.Context(), EvaluateRequest{Context: scope, Phase: NonIssuing})
			if !errors.Is(err, test.want) || (err == nil && result.Decision.Action != Deny) {
				t.Fatal("invalid provider fact did not fail closed", err)
			}
			if err := evaluator.RequireProtectedProviderAdmission(t.Context(), result, scope); !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
				t.Fatal("invalid provider fact produced reusable admission", err)
			}
		})
	}
}

func TestTrustedDeviceUseAliasesCannotReadProviders(t *testing.T) {
	status := cleanSource("status")
	status.Read = func(context.Context, Context) (Signal, error) {
		t.Fatal("unselected trusted-device action reached providers")
		return Signal{}, nil
	}
	evaluator := trustedDeviceProviderEvaluator(t, func() time.Time { return testContext().Now }, status)
	for _, action := range []Action{
		"trusted-device-use", "identity.mfa.Trusted-device-use", "identity.mfa.trusted-device-use ", "identity.mfa.trusted-device-use-all",
	} {
		scope := testContext()
		scope.Operation = action
		if _, err := evaluator.EvaluateProtectedProviders(t.Context(), EvaluateRequest{Context: scope, Phase: NonIssuing}); !errors.Is(err, ErrInvalidAction) {
			t.Fatal("unselected trusted-device action reached protected admission", action, err)
		}
	}
}
