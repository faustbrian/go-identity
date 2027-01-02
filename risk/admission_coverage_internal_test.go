package risk

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/faustbrian/go-audit"
)

func auditedCountedEvaluator(t *testing.T) Evaluator {
	t.Helper()
	now := testContext().Now
	cfg := countedConfig(t, &now, committedCounterStore())
	cfg.DecisionAudit = auditedConfig(t, &now, decisionSink(func(_ context.Context, r audit.Record) (audit.AppendResult, error) {
		return audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted}, nil
	})).DecisionAudit
	e, err := NewEvaluator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// Authentication admission refuses an allowance counted for a read rather
// than before credentials, original facts the policy now denies, and
// cancellation arriving during its reassessment.
func TestRequireAuthenticationAdmissionRefusals(t *testing.T) {
	e := auditedCountedEvaluator(t)
	read := auditRequest(t)
	read.Context.Operation, read.Subject = "identity.profile.get", Subject{User: "user"}
	result, err := e.Evaluate(context.Background(), read)
	if err != nil || result.Decision.Action != Allow {
		t.Fatal("fixture: the audited read did not allow", err)
	}
	if err := e.RequireAuthenticationAdmission(context.Background(), result, read.Context, read.Subject); !errors.Is(err, ErrInvalidAuthenticationAdmission) {
		t.Fatal("a read allowance admitted authentication", err)
	}
	signin := auditRequest(t)
	signin.Context.Operation, signin.Subject = "identity.otp.send", counterSubject()
	result, err = e.Evaluate(context.Background(), signin)
	if err != nil || result.Decision.Action != Allow {
		t.Fatal("fixture: the audited sign-in did not allow", err)
	}
	// The opening and pre-assessment checks pass; the reassessment and its
	// follow-up see the cancellation.
	if err := e.RequireAuthenticationAdmission(&flippingContext{Context: context.Background(), checks: 2}, result, signin.Context, signin.Subject); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation during reassessment was not returned", err)
	}
	denied := result
	provenance := *result.provenance
	provenance.signals = slices.Clone(provenance.signals)
	provenance.signals[0].State = SignalDeny
	denied.provenance = &provenance
	if err := e.RequireAuthenticationAdmission(context.Background(), denied, signin.Context, signin.Subject); !errors.Is(err, ErrInvalidAuthenticationAdmission) {
		t.Fatal("original facts the policy denies admitted authentication", err)
	}
}

// Zero authentication custody prepares nothing, and a selected phone OTP
// signin CAPTCHA profile binds its own configuration identity.
func TestAuthenticationCustodyZeroAndPhoneOTPConfiguration(t *testing.T) {
	if _, err := (AuthenticationAdmissionCustody{}).Prepare(context.Background(), EvaluateResult{}, Context{}, Subject{}); !errors.Is(err, ErrInvalidAuthenticationAdmission) {
		t.Fatal("zero custody prepared", err)
	}
	_, _, _, config, key, _, _ := authenticationCustodyFixture(t)
	var err error
	config.Policy, err = config.Policy.WithPhoneOTPSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	counterConfig := config.Counters.state
	counter, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: config.Policy, Keys: counterConfig.keys, Store: counterConfig.store, Clock: counterConfig.clock, Timeout: counterConfig.timeout})
	if err != nil {
		t.Fatal(err)
	}
	config.Counters = &counter
	evaluator, err := NewEvaluator(config)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := NewAuthenticationAdmissionCustody(AuthenticationAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: "otp-auth-v1", Keys: []EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	generic := custody.state.configuration(key)
	if phone := custody.state.authenticationConfiguration(key, phoneOTPSigninCaptchaAction); phone == generic || phone == ([32]byte{}) {
		t.Fatal("the selected phone OTP signin profile reused the generic configuration identity")
	}
}

// The signup CAPTCHA evaluation refuses the zero evaluator and a nil or
// finished context.
func TestSignupCaptchaEvaluationRefusals(t *testing.T) {
	read := func(context.Context, Context) (CaptchaEvidenceUse, error) {
		t.Fatal("reader called")
		return CaptchaEvidenceUse{}, nil
	}
	request := EvaluateRequest{Context: testContext(), Phase: NonIssuing}
	request.Context.Operation = passwordSignupCaptchaAction
	if got, err := (Evaluator{}).EvaluateSignupWithCaptcha(context.Background(), request, read); got.Decision != (Decision{}) || !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("the zero evaluator evaluated", err)
	}
	e, err := NewEvaluator(evaluatorConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if got, err := e.EvaluateSignupWithCaptcha(nil, request, read); got.Decision != (Decision{}) || !errors.Is(err, ErrInvalidContext) {
		t.Fatal("nil context evaluated", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := e.EvaluateSignupWithCaptcha(cancelled, request, read); got.Decision != (Decision{}) || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context evaluated", err)
	}
}

// Authentication custody prepares only a result whose captured audit
// committed: a genuine allowance stripped of its audit delivery is refused.
func TestAuthenticationCustodyRefusesAResultWithoutACommittedAudit(t *testing.T) {
	custody, request, result, _, _, _, _ := authenticationCustodyFixture(t)
	if _, err := custody.Prepare(context.Background(), result, request.Context, request.Subject); err != nil {
		t.Fatal("fixture: the audited allowance was refused", err)
	}
	stripped := result
	provenance := *result.provenance
	provenance.audit = DecisionDelivery{}
	stripped.provenance = &provenance
	admission, err := custody.Prepare(context.Background(), stripped, request.Context, request.Subject)
	if admission.owner != nil || !errors.Is(err, ErrInvalidAuthenticationAdmission) {
		t.Fatal("a result without a committed audit was prepared", err)
	}
}
