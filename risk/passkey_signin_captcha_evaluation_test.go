package risk

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func passkeySigninCaptchaBinding(t *testing.T) (EvaluateRequest, FlowContext) {
	t.Helper()
	request := signupCaptchaRequest()
	request.Context.Operation = "identity.passkey.signin-verify"
	input := signupCaptchaFlow()
	input.Operation = request.Context.Operation
	flow, err := NewFlowContext(input)
	if err != nil {
		t.Fatal(err)
	}
	return request, flow
}

func TestPasskeySigninCaptchaRequiresExactAuthenticatedUse(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	base := phoneSigninCaptchaPolicy(t)
	selected, err := base.WithPasskeySigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	if repeated, err := selected.WithPasskeySigninCaptcha(); err != nil || repeated != selected {
		t.Fatal("repeated passkey selection changed immutable policy", err)
	}
	e := phoneSigninCaptchaEvaluator(t, selected, &now)
	request, flow := passkeySigninCaptchaBinding(t)
	input, _ := flow.Bindings()
	use := signupCaptchaUse(t, input, request.Context.Attempt, now)
	if result, err := e.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Deny {
		t.Fatal("ordinary evaluation bypassed selected passkey CAPTCHA", err)
	}
	result, err := e.EvaluatePasskeySigninWithCaptcha(t.Context(), request, flow, func(call context.Context, scope Context) (CaptchaEvidenceUse, error) {
		if _, bounded := call.Deadline(); !bounded || scope.Tenant != request.Context.Tenant || scope.Operation != request.Context.Operation || scope.Attempt != request.Context.Attempt {
			t.Fatal("passkey CAPTCHA lost bounded consuming-command scope")
		}
		return use, nil
	})
	if err != nil || result.Decision.Action != Allow || result.provenance == nil {
		t.Fatal("matching authenticated passkey CAPTCHA did not allow", err)
	}
	signal := result.provenance.signals[1]
	if signal.ObservedAt != use.Prepared().Original.PreparedAt || signal.ExpiresAt != use.Prepared().ExpiresAt {
		t.Fatal("passkey CAPTCHA renewed original evidence validity")
	}
	ordinary := phoneSigninCaptchaEvaluator(t, base, &now)
	if result, err := ordinary.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Allow {
		t.Fatal("unselected passkey signin changed", err)
	}
	if _, err := ordinary.EvaluatePasskeySigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("unselected passkey signin read scoped CAPTCHA")
		return use, nil
	}); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("unselected passkey signin admitted scoped entry", err)
	}
	for _, action := range []Action{"identity.passkey.signin-options", "identity.password.signin"} {
		request.Context.Operation = action
		if result, err := e.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Allow {
			t.Fatal("passkey signin selection changed neighbouring operation", action, err)
		}
	}
	for action := range canonicalOperations {
		before, beforeErr := base.Admit(action)
		after, afterErr := selected.Admit(action)
		if beforeErr != nil || afterErr != nil || before.PolicyVersion != after.PolicyVersion || before.Preflight != after.Preflight || before.Profile.Phase != after.Profile.Phase || !slices.Equal(before.Profile.Dimensions, after.Profile.Dimensions) {
			t.Fatal("passkey CAPTCHA changed existing admission identity", action)
		}
		if action != "identity.passkey.signin-verify" && !slices.Equal(before.Profile.RequiredSignals, after.Profile.RequiredSignals) {
			t.Fatal("passkey CAPTCHA changed another action's mandatory signals", action)
		}
	}
}

func TestPasskeySigninCaptchaRejectsMismatchedUse(t *testing.T) {
	for _, scenario := range []string{"tenant", "options", "command", "preauth", "anonymous-flow", "challenge", "fingerprint", "subject", "authenticated", "policy", "zero"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			p, err := phoneSigninCaptchaPolicy(t).WithPasskeySigninCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "policy" {
				state := *p.state
				state.version++
				p = Policy{state: &state}
			}
			e := phoneSigninCaptchaEvaluator(t, p, &now)
			request, flow := passkeySigninCaptchaBinding(t)
			input, _ := flow.Bindings()
			consumer := request.Context.Attempt
			switch scenario {
			case "tenant":
				input.Tenant = "foreign"
			case "options":
				input.Operation = "identity.passkey.signin-options"
			case "command":
				consumer = "AwMDAwMDAwMDAwMDAwMDAw"
			case "preauth":
				input.PreAuthTransaction = "other"
			case "anonymous-flow":
				input.AnonymousFlow = "other"
			case "challenge":
				input.ChallengeID = "other"
			case "fingerprint":
				input.RequestFingerprint = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			case "subject":
				input.AnonymousFlow, input.Subject = "", "user"
			case "authenticated":
				input.Kind, input.AnonymousFlow, input.Subject, input.PreAuthTransaction, input.Session = FlowAuthenticated, "", "user", "", "session"
			}
			use := signupCaptchaUse(t, input, consumer, now)
			if scenario == "zero" {
				use = CaptchaEvidenceUse{}
			}
			result, err := e.EvaluatePasskeySigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
			if err == nil && result.Decision.Action != Deny || result.Decision.Action == Allow {
				t.Fatal("mismatched CAPTCHA admitted passkey signin", err)
			}
		})
	}
}

func TestPasskeySigninCaptchaNeverFallsBackOrRenewsExpiry(t *testing.T) {
	for _, scenario := range []string{"missing", "unavailable", "panic", "expired", "late"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			p, err := testPolicy(t).WithPasskeySigninCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			generic := cleanSource("captcha")
			generic.Read = func(context.Context, Context) (Signal, error) {
				t.Fatal("selected passkey signin fell back to generic CAPTCHA")
				return Signal{}, nil
			}
			e := phoneSigninCaptchaEvaluator(t, p, &now, cleanSource("status"), generic)
			request, flow := passkeySigninCaptchaBinding(t)
			input, _ := flow.Bindings()
			use := signupCaptchaUse(t, input, request.Context.Attempt, now)
			if scenario == "expired" {
				now = use.Prepared().ExpiresAt
			}
			result, err := e.EvaluatePasskeySigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
				switch scenario {
				case "missing":
					return CaptchaEvidenceUse{}, nil
				case "unavailable":
					return use, ErrEvidenceUnavailable
				case "panic":
					panic("synthetic unavailable provider")
				case "late":
					now = now.Add(2 * time.Second)
				}
				return use, nil
			})
			if err == nil && result.Decision.Action != Deny || result.Decision.Action == Allow {
				t.Fatal("missing, unavailable, expired or late CAPTCHA admitted passkey signin", err)
			}
		})
	}
}

func TestPasskeySigninCaptchaRejectsUnsupportedEntryBeforeWork(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	p, err := phoneSigninCaptchaPolicy(t).WithPasskeySigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	e := phoneSigninCaptchaEvaluator(t, p, &now)
	for _, scenario := range []string{"options", "registration", "security-key", "password", "phase", "flow", "tenant", "subject", "nil-reader", "nil-context", "cancelled", "zero-evaluator"} {
		t.Run(scenario, func(t *testing.T) {
			request, flow := passkeySigninCaptchaBinding(t)
			input, _ := flow.Bindings()
			ctx, current := t.Context(), e
			reader := func(context.Context, Context) (CaptchaEvidenceUse, error) {
				t.Fatal("unsupported passkey entry read CAPTCHA")
				return CaptchaEvidenceUse{}, nil
			}
			switch scenario {
			case "options":
				request.Context.Operation = "identity.passkey.signin-options"
			case "registration":
				request.Context.Operation = "identity.passkey.register-verify"
			case "security-key":
				request.Context.Operation = "identity.mfa.security-key-assert-verify"
			case "password":
				request.Context.Operation = "identity.password.signin"
			case "phase":
				request.Phase = PhoneResetInitiation
			case "flow":
				flow = FlowContext{}
			case "tenant":
				input.Tenant = "foreign"
				flow, _ = NewFlowContext(input)
			case "subject":
				input.AnonymousFlow, input.Subject = "", "user"
				flow, _ = NewFlowContext(input)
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
			if _, err := current.EvaluatePasskeySigninWithCaptcha(ctx, request, flow, reader); err == nil {
				t.Fatal("unsupported passkey CAPTCHA entry accepted")
			}
		})
	}
}

func TestPasskeySigninCaptchaPreservesMandatorySignalDecisions(t *testing.T) {
	for _, scenario := range []struct {
		name  string
		state SignalState
		want  DecisionAction
	}{{"deny", SignalDeny, Deny}, {"step-up", SignalStepUp, StepUp}, {"throttle", SignalThrottle, Throttle}} {
		t.Run(scenario.name, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			p, err := phoneSigninCaptchaPolicy(t).WithPasskeySigninCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			status := cleanSource("status")
			status.Read = func(_ context.Context, scope Context) (Signal, error) {
				signal := testSignal(scope, "status", scenario.state)
				if scenario.state == SignalThrottle {
					signal.RetryAfter = time.Second
				}
				return signal, nil
			}
			e := phoneSigninCaptchaEvaluator(t, p, &now, status)
			request, flow := passkeySigninCaptchaBinding(t)
			input, _ := flow.Bindings()
			use := signupCaptchaUse(t, input, request.Context.Attempt, now)
			result, err := e.EvaluatePasskeySigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
				if scenario.state == SignalDeny {
					t.Fatal("irreversible denial evaluated expensive CAPTCHA")
				}
				return use, nil
			})
			if err != nil || result.Decision.Action != scenario.want {
				t.Fatal("passkey CAPTCHA replaced another mandatory decision", err)
			}
			if scenario.state == SignalThrottle && result.Decision.RetryAfter != time.Second {
				t.Fatal("passkey CAPTCHA changed mandatory retry-after")
			}
		})
	}
}

func passkeySigninCaptchaCustody(t *testing.T, config EvaluatorConfig, key EvidenceKey, selected bool) AuthenticationAdmissionCustody {
	t.Helper()
	if selected {
		var err error
		config.Policy, err = config.Policy.WithPasskeySigninCaptcha()
		if err != nil {
			t.Fatal(err)
		}
		original := config.Counters.state
		counter, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: config.Policy, Store: original.store, Clock: original.clock, Timeout: original.timeout, Keys: original.keys})
		if err != nil {
			t.Fatal(err)
		}
		config.Counters = &counter
	}
	e, err := NewEvaluator(config)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := NewAuthenticationAdmissionCustody(AuthenticationAdmissionCustodyConfig{Evaluation: e, ConfigurationID: "passkey-signin-captcha-v1", Keys: []EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	return custody
}

func TestPasskeySigninCaptchaCustodyRejectsHistoricalGenericAdmission(t *testing.T) {
	_, request, _, config, key, now, calls := authenticationCustodyFixture(t)
	request.Context.Operation = "identity.passkey.signin-verify"
	legacy := passkeySigninCaptchaCustody(t, config, key, false)
	result, err := legacy.state.evaluation.Evaluate(t.Context(), request)
	if err != nil || result.Decision.Action != Allow {
		t.Fatal("legacy generic CAPTCHA fixture did not allow", err)
	}
	original, err := legacy.Prepare(t.Context(), result, request.Context, request.Subject)
	if err != nil {
		t.Fatal("legacy generic CAPTCHA admission was not retained", err)
	}
	retained := original.Prepared()
	selected := passkeySigninCaptchaCustody(t, config, key, true)
	beforeCalls := *calls
	restored, err := selected.Restore(t.Context(), retained, request.Context, request.Subject)
	if !errors.Is(err, ErrInvalidAuthenticationAdmission) || restored.CheckAt(t.Context(), *now) == nil {
		t.Fatal("selected passkey signin restored historical generic CAPTCHA as exact evidence", err)
	}
	freshLegacy := passkeySigninCaptchaCustody(t, config, key, false)
	restored, err = freshLegacy.Restore(t.Context(), retained, request.Context, request.Subject)
	if err != nil || restored.CheckAt(t.Context(), *now) != nil {
		t.Fatal("unselected legacy admission compatibility changed", err)
	}
	if *calls != beforeCalls {
		t.Fatal("restoring historical admission repeated provider, counter or audit work")
	}
}

func TestPasskeySigninCaptchaCustodyRestoresSelectedExactEvidence(t *testing.T) {
	_, request, _, config, key, now, calls := authenticationCustodyFixture(t)
	request.Context.Operation = "identity.passkey.signin-verify"
	input := signupCaptchaFlow()
	input.Tenant, input.Operation = request.Context.Tenant, request.Context.Operation
	flow, err := NewFlowContext(input)
	if err != nil {
		t.Fatal(err)
	}
	use := signupCaptchaUse(t, input, request.Context.Attempt, *now)
	selected := passkeySigninCaptchaCustody(t, config, key, true)
	result, err := selected.state.evaluation.EvaluatePasskeySigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		return use, nil
	})
	if err != nil || result.Decision.Action != Allow {
		t.Fatal("selected exact CAPTCHA fixture did not allow", err)
	}
	original, err := selected.Prepare(t.Context(), result, request.Context, request.Subject)
	if err != nil {
		t.Fatal("selected exact CAPTCHA admission was not retained", err)
	}
	fresh := passkeySigninCaptchaCustody(t, config, key, true)
	beforeCalls := *calls
	restored, err := fresh.Restore(t.Context(), original.Prepared(), request.Context, request.Subject)
	if err != nil || restored.CheckAt(t.Context(), *now) != nil {
		t.Fatal("same selected policy failed to restore authentic exact evidence", err)
	}
	if *calls != beforeCalls {
		t.Fatal("selected restoration repeated provider, counter or audit work")
	}
}

func TestPasskeySigninCaptchaCustodyPreservesSiblingAdmissions(t *testing.T) {
	_, request, _, config, key, now, _ := authenticationCustodyFixture(t)
	legacy := passkeySigninCaptchaCustody(t, config, key, false)
	selected := passkeySigninCaptchaCustody(t, config, key, true)
	for _, operation := range []Action{"identity.passkey.signin-options", "identity.password.signin", "identity.otp.send"} {
		t.Run(string(operation), func(t *testing.T) {
			request.Context.Operation = operation
			result, err := legacy.state.evaluation.Evaluate(t.Context(), request)
			if err != nil || result.Decision.Action != Allow {
				t.Fatal("sibling admission fixture did not allow", err)
			}
			original, err := legacy.Prepare(t.Context(), result, request.Context, request.Subject)
			if err != nil {
				t.Fatal("legacy sibling admission was not retained", err)
			}
			restored, err := selected.Restore(t.Context(), original.Prepared(), request.Context, request.Subject)
			if err != nil || restored.CheckAt(t.Context(), *now) != nil {
				t.Fatal("selecting passkey CAPTCHA invalidated unrelated retained admission", err)
			}
		})
	}
}
