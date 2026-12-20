package risk

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-identity"
)

func otpSigninCaptchaBinding(t *testing.T) (EvaluateRequest, FlowContext) {
	t.Helper()
	request := signupCaptchaRequest()
	request.Context.Operation = "identity.otp.signin"
	input := signupCaptchaFlow()
	input.Operation = request.Context.Operation
	flow, err := NewFlowContext(input)
	if err != nil {
		t.Fatal(err)
	}
	return request, flow
}

func TestOTPSigninCaptchaRequiresExactAuthenticatedUse(t *testing.T) {
	now := testContext().Now.Add(time.Second)
	base := phoneSigninCaptchaPolicy(t)
	selected, err := base.WithOTPSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	if repeated, err := selected.WithOTPSigninCaptcha(); err != nil || repeated != selected {
		t.Fatal("repeated OTP signin selection changed immutable policy", err)
	}
	evaluator := phoneSigninCaptchaEvaluator(t, selected, &now)
	request, flow := otpSigninCaptchaBinding(t)
	input, _ := flow.Bindings()
	use := signupCaptchaUse(t, input, request.Context.Attempt, now)
	if result, err := evaluator.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Deny {
		t.Fatal("ordinary evaluation bypassed selected OTP signin CAPTCHA", err)
	}
	result, err := evaluator.EvaluateOTPSigninWithCaptcha(t.Context(), request, flow, func(call context.Context, scope Context) (CaptchaEvidenceUse, error) {
		if _, bounded := call.Deadline(); !bounded || scope.Tenant != request.Context.Tenant || scope.Operation != request.Context.Operation || scope.Attempt != request.Context.Attempt {
			t.Fatal("OTP signin reader lost bounded consuming-command scope")
		}
		return use, nil
	})
	if err != nil || result.Decision.Action != Allow || result.provenance == nil {
		t.Fatal("matching original OTP signin evidence did not allow", err)
	}
	signal := result.provenance.signals[1]
	if signal.ObservedAt != use.Prepared().Original.PreparedAt || signal.ExpiresAt != use.Prepared().ExpiresAt {
		t.Fatal("OTP signin CAPTCHA renewed original evidence dates")
	}
	ordinary := phoneSigninCaptchaEvaluator(t, base, &now)
	if result, err := ordinary.Evaluate(t.Context(), request); err != nil || result.Decision.Action != Allow {
		t.Fatal("selection changed the unselected original policy", err)
	}
	if _, err := ordinary.EvaluateOTPSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("unselected OTP signin consulted scoped evidence")
		return use, nil
	}); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("unselected policy admitted the scoped entry", err)
	}
	for action := range canonicalOperations {
		before, beforeErr := base.Admit(action)
		after, afterErr := selected.Admit(action)
		if beforeErr != nil || afterErr != nil || before.PolicyVersion != after.PolicyVersion || before.Preflight != after.Preflight || before.Profile.Phase != after.Profile.Phase || !slices.Equal(before.Profile.Dimensions, after.Profile.Dimensions) {
			t.Fatal("OTP signin selection changed existing operation identity", action)
		}
		if action != request.Context.Operation && !slices.Equal(before.Profile.RequiredSignals, after.Profile.RequiredSignals) {
			t.Fatal("OTP signin selection changed another operation's signals", action)
		}
	}
}

func TestOTPSigninCaptchaRejectsForeignMissingAndExpiredUse(t *testing.T) {
	for _, scenario := range []string{"tenant", "action", "command", "preauth", "anonymous-flow", "challenge", "fingerprint", "zero", "unavailable", "panic", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			selected, err := testPolicy(t).WithOTPSigninCaptcha()
			if err != nil {
				t.Fatal(err)
			}
			generic := cleanSource("captcha")
			generic.Read = func(context.Context, Context) (Signal, error) {
				t.Fatal("selected OTP signin fell back to generic CAPTCHA")
				return Signal{}, nil
			}
			evaluator := phoneSigninCaptchaEvaluator(t, selected, &now, cleanSource("status"), generic)
			request, flow := otpSigninCaptchaBinding(t)
			input, _ := flow.Bindings()
			consumer := request.Context.Attempt
			switch scenario {
			case "tenant":
				input.Tenant = "foreign"
			case "action":
				input.Operation = "identity.otp.send"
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
			}
			use := signupCaptchaUse(t, input, consumer, now)
			if scenario == "expired" {
				now = use.Prepared().ExpiresAt
			}
			result, err := evaluator.EvaluateOTPSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) {
				switch scenario {
				case "zero":
					return CaptchaEvidenceUse{}, nil
				case "unavailable":
					return use, errors.New("unavailable")
				case "panic":
					panic("private callback detail")
				}
				return use, nil
			})
			if err == nil && result.Decision.Action != Deny || result.Decision.Action == Allow {
				t.Fatal("foreign or unavailable OTP signin evidence admitted", err)
			}
		})
	}
}

func otpSigninCaptchaCustody(t *testing.T, config EvaluatorConfig, key EvidenceKey, selected bool) AuthenticationAdmissionCustody {
	t.Helper()
	var err error
	if selected {
		config.Policy, err = config.Policy.WithOTPSigninCaptcha()
		if err != nil {
			t.Fatal(err)
		}
		counterConfig := config.Counters.state
		counter, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: config.Policy, Keys: counterConfig.keys, Store: counterConfig.store, Clock: counterConfig.clock, Timeout: counterConfig.timeout})
		if err != nil {
			t.Fatal(err)
		}
		config.Counters = &counter
	}
	evaluator, err := NewEvaluator(config)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := NewAuthenticationAdmissionCustody(AuthenticationAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: "otp-auth-v1", Keys: []EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	return custody
}

func TestOTPSigninCaptchaCustodyRejectsGenericHistoryAndRestoresExactUse(t *testing.T) {
	_, request, _, config, key, now, calls := authenticationCustodyFixture(t)
	request.Context.Operation = "identity.otp.signin"
	legacy := otpSigninCaptchaCustody(t, config, key, false)
	result, err := legacy.state.evaluation.Evaluate(t.Context(), request)
	if err != nil || result.Decision.Action != Allow {
		t.Fatal("original generic OTP signin fixture did not allow", err)
	}
	historical, err := legacy.Prepare(t.Context(), result, request.Context, request.Subject)
	if err != nil {
		t.Fatal(err)
	}
	selected := otpSigninCaptchaCustody(t, config, key, true)
	beforeCalls := *calls
	if _, err := selected.Restore(t.Context(), historical.Prepared(), request.Context, request.Subject); !errors.Is(err, ErrInvalidAuthenticationAdmission) || *calls != beforeCalls {
		t.Fatal("selected OTP signin restored generic-source history or repeated IO", err)
	}
	input := signupCaptchaFlow()
	input.Tenant, input.Operation = request.Context.Tenant, request.Context.Operation
	flow, err := NewFlowContext(input)
	if err != nil {
		t.Fatal(err)
	}
	use := signupCaptchaUse(t, input, request.Context.Attempt, *now)
	result, err = selected.state.evaluation.EvaluateOTPSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
	if err != nil || result.Decision.Action != Allow || selected.state.evaluation.RequireAuthenticationAdmission(t.Context(), result, request.Context, request.Subject) != nil {
		t.Fatal("original counted and audited exact OTP signin use did not allow", err)
	}
	admission, err := selected.Prepare(t.Context(), result, request.Context, request.Subject)
	if err != nil {
		t.Fatal(err)
	}
	fresh := otpSigninCaptchaCustody(t, config, key, true)
	beforeCalls = *calls
	restored, err := fresh.Restore(t.Context(), admission.Prepared(), request.Context, request.Subject)
	if err != nil || restored.Check(t.Context()) != nil || *calls != beforeCalls {
		t.Fatal("fresh OTP signin custody did not preserve original no-IO admission", err)
	}
	if historical.Prepared().CounterFingerprint != admission.Prepared().CounterFingerprint {
		t.Fatal("OTP signin selection reset original velocity identity")
	}
	*now = use.Prepared().ExpiresAt
	if err := restored.Check(t.Context()); !errors.Is(err, ErrInvalidAuthenticationAdmission) {
		t.Fatal("restored OTP signin admission renewed original exclusive expiry", err)
	}
}

func TestOTPSigninCaptchaKeepsCounterAndAuditDenials(t *testing.T) {
	for _, scenario := range []string{"counter-unknown", "threshold", "audit"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now.Add(time.Second)
			mutations, audits := 0, 0
			config := countedConfig(t, &now, counterStoreFunc(func(_ context.Context, command CounterCommand) (CounterResult, error) {
				mutations++
				if scenario == "counter-unknown" {
					return NewCounterResult(command, CounterUnknown, nil)
				}
				value := uint64(1)
				if scenario == "threshold" {
					value = command.Bindings().Limit + 1
				}
				return NewCounterResult(command, CounterCommitted, snapshotFor(command, value))
			}))
			config.DecisionAudit = auditedConfig(t, &now, func(_ context.Context, record audit.Record) (audit.AppendResult, error) {
				audits++
				if scenario == "audit" {
					return audit.AppendResult{}, errors.New("unavailable")
				}
				return audit.AppendResult{RecordID: record.ID(), Status: audit.AppendAccepted}, nil
			}).DecisionAudit
			for i := range config.Sources {
				config.Sources[i].Version = "source-v1"
			}
			signing, digest := [32]byte{0x51}, [32]byte{0x61}
			key, err := NewEvidenceKey(1, signing[:], digest[:])
			if err != nil {
				t.Fatal(err)
			}
			selected := otpSigninCaptchaCustody(t, config, key, true)
			request := auditRequest(t)
			request.Context.Operation, request.Subject = "identity.otp.signin", counterSubject()
			input := signupCaptchaFlow()
			input.Tenant, input.Operation = request.Context.Tenant, request.Context.Operation
			flow, err := NewFlowContext(input)
			if err != nil {
				t.Fatal(err)
			}
			use := signupCaptchaUse(t, input, request.Context.Attempt, now)
			result, err := selected.state.evaluation.EvaluateOTPSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
			if mutations != 1 || audits != 1 {
				t.Fatal("OTP signin bypassed or repeated existing counter/audit owners", mutations, audits)
			}
			if scenario == "audit" {
				if !errors.Is(err, ErrDecisionAuditUnavailable) {
					t.Fatal("audit failure lost fail-closed attribution", err)
				}
			} else {
				want := Deny
				if scenario == "threshold" {
					want = Throttle
				}
				if err != nil || result.Decision.Action != want {
					t.Fatal("clean CAPTCHA bypassed existing counter policy", err)
				}
			}
			if err := selected.state.evaluation.RequireAuthenticationAdmission(t.Context(), result, request.Context, request.Subject); !errors.Is(err, ErrInvalidAuthenticationAdmission) {
				t.Fatal("restricted OTP signin result granted admission", err)
			}
		})
	}
}

func TestOTPSigninCaptchaKeepsSiblingCustodyAndRejectsOtherEntries(t *testing.T) {
	_, request, _, config, key, now, calls := authenticationCustodyFixture(t)
	legacy := otpSigninCaptchaCustody(t, config, key, false)
	selected := otpSigninCaptchaCustody(t, config, key, true)
	for _, operation := range []Action{"identity.otp.send", "identity.otp.check", "identity.password.signin", "identity.phone.signin"} {
		t.Run(string(operation), func(t *testing.T) {
			request.Context.Operation = operation
			result, err := legacy.state.evaluation.Evaluate(t.Context(), request)
			if err != nil || result.Decision.Action != Allow {
				t.Fatal("original sibling fixture did not allow", err)
			}
			admission, err := legacy.Prepare(t.Context(), result, request.Context, request.Subject)
			if err != nil {
				t.Fatal(err)
			}
			beforeCalls := *calls
			restored, err := selected.Restore(t.Context(), admission.Prepared(), request.Context, request.Subject)
			if err != nil || restored.CheckAt(t.Context(), *now) != nil || *calls != beforeCalls {
				t.Fatal("OTP signin selection invalidated or redispatched sibling custody", err)
			}
			if _, err := selected.state.evaluation.EvaluateOTPSigninWithCaptcha(t.Context(), request, FlowContext{}, func(context.Context, Context) (CaptchaEvidenceUse, error) {
				t.Fatal("foreign operation consulted OTP signin proof")
				return CaptchaEvidenceUse{}, nil
			}); !errors.Is(err, ErrInvalidAction) || *calls != beforeCalls {
				t.Fatal("foreign operation entered OTP signin work", err)
			}
		})
	}
	if _, err := (Policy{}).WithOTPSigninCaptcha(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("zero policy selected OTP signin CAPTCHA", err)
	}
}

func TestOTPSigninCaptchaAuditsRejectedOriginalUseAfterCounting(t *testing.T) {
	for _, scenario := range []string{"wrong-consumer", "exact-expiry", "audit-unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			_, request, _, config, key, now, _ := authenticationCustodyFixture(t)
			request.Context.Operation = "identity.otp.signin"
			mutations := 0
			originalCounter := config.Counters.state
			counter, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: config.Policy, Keys: originalCounter.keys, Clock: originalCounter.clock, Timeout: originalCounter.timeout, Store: counterStoreFunc(func(_ context.Context, command CounterCommand) (CounterResult, error) {
				mutations++
				return NewCounterResult(command, CounterCommitted, snapshotFor(command, 1))
			})})
			if err != nil {
				t.Fatal(err)
			}
			config.Counters = &counter
			var records []audit.Record
			config.DecisionAudit = auditedConfig(t, now, func(_ context.Context, record audit.Record) (audit.AppendResult, error) {
				records = append(records, record)
				if scenario == "audit-unavailable" {
					return audit.AppendResult{}, audit.NewAppendError(audit.AppendRejected, errors.New("unavailable"))
				}
				return audit.AppendResult{RecordID: record.ID(), Status: audit.AppendAccepted}, nil
			}).DecisionAudit
			for i := range config.Sources {
				if config.Sources[i].Name == "captcha" {
					config.Sources[i].Read = func(context.Context, Context) (Signal, error) {
						t.Fatal("rejected original use fell back to generic CAPTCHA")
						return Signal{}, nil
					}
				}
			}
			selected := otpSigninCaptchaCustody(t, config, key, true)
			input := signupCaptchaFlow()
			input.Tenant, input.Operation = request.Context.Tenant, request.Context.Operation
			flow, err := NewFlowContext(input)
			if err != nil {
				t.Fatal(err)
			}
			consumer := request.Context.Attempt
			if scenario != "exact-expiry" {
				consumer = "AwMDAwMDAwMDAwMDAwMDAw"
			}
			use := signupCaptchaUse(t, input, consumer, *now)
			if scenario == "exact-expiry" {
				*now = use.Prepared().ExpiresAt
			}
			result, err := selected.state.evaluation.EvaluateOTPSigninWithCaptcha(t.Context(), request, flow, func(context.Context, Context) (CaptchaEvidenceUse, error) { return use, nil })
			if !errors.Is(err, ErrInvalidSignal) {
				t.Fatal("scoped-use rejection lost original typed cause", err)
			}
			if mutations != 1 || result.counter == nil || result.counter.Outcome != CounterCommitted {
				t.Fatal("rejected use erased or repeated the original counted outcome", mutations)
			}
			if result.Decision.Action != Deny || len(records) != 1 {
				t.Fatal("counted scoped-use rejection lacked terminal audited denial", result.Decision.Action, len(records), err)
			}
			if scenario == "audit-unavailable" {
				if !errors.Is(err, ErrDecisionAuditUnavailable) || result.Audit.Outcome() == audit.AppendCommitted {
					t.Fatal("scoped-use rejection erased required audit failure", err)
				}
			} else if result.Audit.Outcome() != audit.AppendCommitted {
				t.Fatal("scoped-use denial audit was not committed", err)
			}
			record := records[0]
			if record.ID() != result.Audit.Record().ID() || record.Outcome() != audit.OutcomeDenied || record.ReasonCode() != string(identity.SecurityRiskDenied) || record.Context().TenantID() != request.Context.Tenant || record.Subject().ID() != request.Context.Attempt || record.Attributes()["command.id"] != string(request.Attribution.CommandID) {
				t.Fatal("scoped-use denial lost exact canonical audit attribution")
			}
			if result.provenance != nil {
				t.Fatal("rejected scoped use retained issuing provenance")
			}
		})
	}
}

func TestOTPSigninCaptchaCorrectionPreservesMalformedGenericSignalRejection(t *testing.T) {
	now := testContext().Now
	mutations, audits := 0, 0
	config := countedConfig(t, &now, counterStoreFunc(func(_ context.Context, command CounterCommand) (CounterResult, error) {
		mutations++
		return NewCounterResult(command, CounterCommitted, snapshotFor(command, 1))
	}))
	config.DecisionAudit = auditedConfig(t, &now, func(_ context.Context, record audit.Record) (audit.AppendResult, error) {
		audits++
		return audit.AppendResult{RecordID: record.ID(), Status: audit.AppendAccepted}, nil
	}).DecisionAudit
	config.Sources[0].Read = func(_ context.Context, scope Context) (Signal, error) {
		signal := testSignal(scope, "status", SignalClean)
		signal.Operation = "identity.otp.send"
		return signal, nil
	}
	evaluator, err := NewEvaluator(config)
	if err != nil {
		t.Fatal(err)
	}
	request := auditRequest(t)
	request.Context.Operation, request.Subject = "identity.otp.signin", counterSubject()
	result, err := evaluator.Evaluate(t.Context(), request)
	if !errors.Is(err, ErrInvalidSignal) || result.Decision != (Decision{}) || audits != 0 || mutations != 1 || result.counter == nil || result.counter.Outcome != CounterCommitted {
		t.Fatal("scoped-use correction broadened malformed generic source behavior", err)
	}
}
