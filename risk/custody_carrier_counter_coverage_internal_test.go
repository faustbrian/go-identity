package risk

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Zero verifier custody transfers nothing and matches nothing, and issuer
// custody is accepted only with the same configuration and replay keys.
func TestCaptchaVerifierAndIssuerCustodyRefusals(t *testing.T) {
	if (CaptchaVerifierCustody{}).NativeIdentities() != nil || (CaptchaVerifierCustody{}).SameVerifier(CaptchaVerifierCustody{}) {
		t.Fatal("zero verifier custody transferred or matched")
	}
	now := testContext().Now
	config := captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing})
	custody := func(c CaptchaEvidenceIssuerConfig) CaptchaEvidenceCustody {
		got, err := NewCaptchaEvidenceCustody(c)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	base := custody(config)
	if err := base.ValidateIssuerCustody(base); err != nil {
		t.Fatal("fixture: custody did not validate itself", err)
	}
	if err := (CaptchaEvidenceCustody{}).ValidateIssuerCustody(base); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("zero custody validated", err)
	}
	other, err := NewEvidenceKey(2, []byte(strings.Repeat("e", 32)), []byte(strings.Repeat("f", 32)))
	if err != nil {
		t.Fatal(err)
	}
	rekeyed := config
	rekeyed.Keys = []EvidenceKey{other}
	if err := base.ValidateIssuerCustody(custody(rekeyed)); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("custody with other evidence keys validated", err)
	}
	rc := config.Replay.state.config
	replayKey, err := NewCaptchaReplayKey(2, []byte(strings.Repeat("r", 32)))
	if err != nil {
		t.Fatal(err)
	}
	rc.Keys = []CaptchaReplayKey{replayKey}
	replayed := config
	replayed.Replay, err = NewCaptchaReplayPolicy(rc)
	if err != nil {
		t.Fatal(err)
	}
	if err := base.ValidateIssuerCustody(custody(replayed)); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("custody with other replay keys validated", err)
	}
}

// Carrier assessment refuses a nil or finished context and an unusable
// clock; zero projects to empty metadata, and a recovery number admits only
// digits after its country code.
func TestCarrierAssessmentRefusals(t *testing.T) {
	if (CarrierAssessment{}).Metadata() != (CarrierMetadata{}) {
		t.Fatal("zero assessment projected metadata")
	}
	now := testContext().Now
	e, err := NewCarrierEvaluator(carrierConfig(t, &now))
	if err != nil {
		t.Fatal(err)
	}
	request := CarrierRequest{Binding: phoneBinding(), Phase: PhoneResetInitiation}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if got, err := e.Assess(nil, request); got.state != nil || !errors.Is(err, ErrInvalidCarrierRequest) {
		t.Fatal("nil context assessed", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := e.Assess(cancelled, request); got.state != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context assessed", err)
	}
	cc := carrierConfig(t, &now)
	cc.Clock = func() time.Time { return time.Time{} }
	unclocked, err := NewCarrierEvaluator(cc)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := unclocked.Assess(context.Background(), request); got.state != nil || !errors.Is(err, ErrCarrierEvaluationUnavailable) {
		t.Fatal("assessed with an unusable clock", err)
	}
	if canonicalRecoveryNumber("+35840x234567") {
		t.Fatal("a recovery number with a letter was canonical")
	}
}

// Counter results refuse an unknown outcome, the coordinator refuses a typed
// nil store, preparation refuses an unusable clock, and an identifier digest
// must be lowercase hex.
func TestCounterConstructionAndPreparationRefusals(t *testing.T) {
	now := testContext().Now
	cfg := countedConfig(t, &now, committedCounterStore())
	command, err := cfg.Counters.Prepare(countedRequest("identity.password.signin").Context, counterSubject(), BeforeCredential)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCounterResult(command, CounterOutcome(99), nil); !errors.Is(err, ErrInvalidCounterResult) {
		t.Fatal("an unknown counter outcome was accepted", err)
	}
	key, err := NewCounterDigestKey(7, []byte(strings.Repeat("1", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: cfg.Policy, Store: counterStoreFunc(nil), Clock: func() time.Time { return now }, Timeout: time.Second, Keys: []CounterDigestKey{key}}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("a typed nil store was accepted", err)
	}
	unclocked, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: cfg.Policy, Store: committedCounterStore(), Clock: func() time.Time { return time.Time{} }, Timeout: time.Second, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unclocked.Prepare(countedRequest("identity.password.signin").Context, counterSubject(), BeforeCredential); !errors.Is(err, ErrInvalidCounterCommand) {
		t.Fatal("prepared with an unusable clock", err)
	}
	subject := counterSubject()
	subject.IdentifierDigest = strings.Repeat("G", 64)
	if _, err := cfg.Counters.Prepare(countedRequest("identity.password.signin").Context, subject, BeforeCredential); !errors.Is(err, ErrInvalidCounterCommand) {
		t.Fatal("a non-hex identifier digest was prepared", err)
	}
}
