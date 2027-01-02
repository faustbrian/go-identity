package risk

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// flippingContext answers Err with nil for its first checks calls, then with
// context.Canceled, so a row can cancel between two adjacent checks.
type flippingContext struct {
	context.Context
	checks int
}

func (c *flippingContext) Err() error {
	if c.checks == 0 {
		return context.Canceled
	}
	c.checks--
	return nil
}

// protectedCustodyFixture prepares one protected provider admission over an
// evaluator whose clock the row controls.
func protectedCustodyFixture(t *testing.T, clock *func() time.Time) (ProtectedProviderAdmissionCustody, ProtectedProviderAdmission, Context, Evaluator) {
	t.Helper()
	config := testPolicyConfig()
	config.Profiles[1].RequiredSignals = []string{"velocity", "status", "captcha"}
	policy, err := NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	sources := []Source{cleanSource("velocity"), cleanSource("status"), cleanSource("captcha")}
	for i := range sources {
		sources[i].Version = "source-v1"
	}
	e, err := NewEvaluator(EvaluatorConfig{Policy: policy, Clock: func() time.Time { return (*clock)() }, Timeout: time.Second, Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewEvidenceKey(1, bytes.Repeat([]byte{91}, 32), bytes.Repeat([]byte{92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	custody, err := NewProtectedProviderAdmissionCustody(ProtectedProviderAdmissionCustodyConfig{Evaluation: e, ConfigurationID: "mfa-providers-v1", Keys: []EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	c := testContext()
	c.Operation = "identity.mfa.totp-verify"
	r, err := e.EvaluateProtectedProviders(t.Context(), EvaluateRequest{Context: c, Phase: NonIssuing})
	if err != nil {
		t.Fatal(err)
	}
	a, err := custody.Prepare(t.Context(), r, c)
	if err != nil {
		t.Fatal(err)
	}
	return custody, a, c, e
}

// Prepare refuses zero custody and a result this custody's evaluator did not
// produce; Restore refuses a nil or finished context, cancellation after its
// assessment and facts the policy no longer allows.
func TestProtectedProviderCustodyPrepareAndRestoreRefusals(t *testing.T) {
	now := testContext().Now
	clock := func() time.Time { return now }
	custody, admission, scope, _ := protectedCustodyFixture(t, &clock)
	if got, err := (ProtectedProviderAdmissionCustody{}).Prepare(t.Context(), EvaluateResult{}, scope); got.owner != nil || !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
		t.Fatal("zero custody prepared", err)
	}
	if _, err := custody.Prepare(t.Context(), EvaluateResult{}, scope); err == nil {
		t.Fatal("a result from no evaluator was prepared")
	}
	prepared := admission.Prepared()
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if got, err := custody.Restore(nil, prepared, scope); got.owner != nil || !errors.Is(err, ErrInvalidContext) {
		t.Fatal("nil context restored", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := custody.Restore(cancelled, prepared, scope); got.owner != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context restored", err)
	}
	// The first check opens Restore; the assessment checks once more.
	if got, err := custody.Restore(&flippingContext{Context: t.Context(), checks: 2}, prepared, scope); got.owner != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation after the assessment restored", err)
	}
	denied := admission.Prepared()
	denied.Signals[0].State = SignalDeny
	if got, err := custody.Restore(t.Context(), denied, scope); got.owner != nil || !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
		t.Fatal("facts the policy denies restored", err)
	}
}

// Check refuses a nil or finished context, zero custody, a panicking clock
// and a clock behind the admission's preparation; CheckAt refuses a nil or
// finished context and cancellation after its assessment.
func TestProtectedProviderAdmissionCheckRefusals(t *testing.T) {
	now := testContext().Now
	clock := func() time.Time { return now }
	_, admission, _, _ := protectedCustodyFixture(t, &clock)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if err := admission.Check(nil); !errors.Is(err, ErrInvalidContext) {
		t.Fatal("nil context checked", err)
	}
	if err := admission.Check(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context checked", err)
	}
	if err := (ProtectedProviderAdmission{}).Check(t.Context()); !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
		t.Fatal("zero admission checked", err)
	}
	clock = func() time.Time { panic("clock unavailable") }
	if err := admission.Check(t.Context()); !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
		t.Fatal("a panicking clock checked", err)
	}
	clock = func() time.Time { return now.Add(-time.Second) }
	if err := admission.Check(t.Context()); !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
		t.Fatal("a clock behind preparation checked", err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if err := admission.CheckAt(nil, now); !errors.Is(err, ErrInvalidContext) {
		t.Fatal("nil context checked at", err)
	}
	if err := admission.CheckAt(cancelled, now); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context checked at", err)
	}
	if err := admission.CheckAt(&flippingContext{Context: t.Context(), checks: 2}, now); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation after the assessment checked", err)
	}
}
