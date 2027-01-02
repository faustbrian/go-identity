package risk

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// preparedIssue runs one issuance whose executor captures the issue it is
// handed and answers missing, so a row can restore, mutate or materialize it.
func preparedIssue(t *testing.T) (PhoneEvidenceIssuer, EvidenceIssue, time.Time) {
	t.Helper()
	now := testContext().Now
	var captured EvidenceIssue
	executor := evidenceExecutor{resolve: missingEvidence, execute: func(_ context.Context, i EvidenceIssue) (EvidenceExecution, error) {
		captured = i
		r, err := i.Materialize(now)
		if err != nil {
			return EvidenceExecution{}, err
		}
		return NewEvidenceExecution(i.Intent(), EvidenceCommitted, r)
	}}
	issuer, err := NewPhoneEvidenceIssuer(issuerConfig(t, &now, executor))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Evaluate(context.Background(), issuanceRequest()); err != nil || captured.state == nil {
		t.Fatal("no issue prepared", err)
	}
	return issuer, captured, now
}

// A key whose material is all zero is refused even at the right length, and
// an evidence reference outside its fixed length is refused before parsing.
func TestEvidenceKeyAndReferenceRefuseDegenerateInput(t *testing.T) {
	if _, err := NewEvidenceKey(1, make([]byte, 32), bytes.Repeat([]byte{1}, 32)); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("zero signing key accepted", err)
	}
	if _, err := NewEvidenceKey(1, bytes.Repeat([]byte{1}, 32), make([]byte, 32)); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("zero digest key accepted", err)
	}
	for _, value := range []string{"", "re1.1", string(bytes.Repeat([]byte{'a'}, 104)), string(bytes.Repeat([]byte{'a'}, 93))} {
		if _, err := ParseRiskEvidenceRef(value); !errors.Is(err, ErrInvalidEvidenceExecution) {
			t.Fatal("reference outside its length accepted", len(value), err)
		}
	}
}

// Zero values project to zero, and a restored native issue exposes exactly
// the one binding it was restored from.
func TestEvidenceZeroValuesAndRestoredBindings(t *testing.T) {
	if (EvidenceIntent{}).Bindings() != nil || (EvidenceIssue{}).Prepared() != (PreparedEvidence{}) || (EvidenceIssue{}).Intent().state != nil {
		t.Fatal("zero evidence projected state")
	}
	if _, err := (EvidenceIssue{}).Materialize(testContext().Now); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("zero issue materialized", err)
	}
	issuer, issue, _ := preparedIssue(t)
	prepared := issue.Prepared()
	restored, err := issuer.RestoreIssue(prepared)
	if err != nil {
		t.Fatal(err)
	}
	bindings := restored.Intent().Bindings()
	if len(bindings) != 1 || bindings[0] != prepared.Binding {
		t.Fatal("restored issue exposed another binding", bindings)
	}
}

// The issuer restores only a prepared command signed under one of its keys;
// a zero issuer, or a key version it does not hold, restores nothing.
func TestEvidenceIssuerRestoreRefusesUnknownKeyVersion(t *testing.T) {
	issuer, issue, _ := preparedIssue(t)
	prepared := issue.Prepared()
	if _, err := (PhoneEvidenceIssuer{}).RestoreIssue(prepared); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("zero issuer restored", err)
	}
	if _, err := (EvidenceKey{}).RestoreIssue(prepared); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("zero key restored", err)
	}
	prepared.Binding.KeyVersion = 9
	if _, err := issuer.RestoreIssue(prepared); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("unknown key version restored", err)
	}
}

// The issuer refuses a zero or self-aliased key at startup.
func TestEvidenceIssuerRefusesDegenerateKeys(t *testing.T) {
	now := testContext().Now
	zero := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence})
	zero.Keys = []EvidenceKey{{}}
	if _, err := NewPhoneEvidenceIssuer(zero); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("zero key accepted", err)
	}
	aliased := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence})
	aliased.Keys = []EvidenceKey{{version: 1, signing: [32]byte{1}, digest: [32]byte{1}}}
	if _, err := NewPhoneEvidenceIssuer(aliased); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("signing key reused as digest key accepted", err)
	}
}

// A command ID of sixteen zero bytes or not in base64, a request outside the
// counter scope and a foreign policy version are refused with the request,
// before any executor or provider work.
func TestEvidenceRefusesAllZeroCommandID(t *testing.T) {
	now := testContext().Now
	issuer, err := NewPhoneEvidenceIssuer(issuerConfig(t, &now, evidenceExecutor{resolve: func(context.Context, EvidenceIntent) (EvidenceExecution, error) {
		t.Fatal("executor reached")
		return EvidenceExecution{}, nil
	}}))
	if err != nil {
		t.Fatal(err)
	}
	r := issuanceRequest()
	r.CommandID = "AAAAAAAAAAAAAAAAAAAAAA"
	if got, err := issuer.Evaluate(context.Background(), r); got != (PhoneEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Fatal("all-zero command accepted", err)
	}
	r = issuanceRequest()
	r.CommandID = "!!!!!!!!!!!!!!!!!!!!!!"
	if got, err := issuer.Evaluate(context.Background(), r); got != (PhoneEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Fatal("non-base64 command accepted", err)
	}
	r = issuanceRequest()
	r.Recovery.Binding.Attempt = ""
	if got, err := issuer.Evaluate(context.Background(), r); got != (PhoneEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Fatal("request outside the counter scope accepted", err)
	}
	r = issuanceRequest()
	r.Recovery.Binding.PolicyVersion++
	if got, err := issuer.Evaluate(context.Background(), r); got != (PhoneEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Fatal("foreign policy version accepted", err)
	}
}

// Evaluate and Recover refuse a nil or finished context, and an invalid
// request, before the executor runs.
func TestEvidenceEvaluateAndRecoverRefuseContextAndRequest(t *testing.T) {
	now := testContext().Now
	issuer, err := NewPhoneEvidenceIssuer(issuerConfig(t, &now, evidenceExecutor{resolve: func(context.Context, EvidenceIntent) (EvidenceExecution, error) {
		t.Fatal("executor reached")
		return EvidenceExecution{}, nil
	}}))
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	bad := issuanceRequest()
	bad.Actor = ""
	for name, call := range map[string]func(context.Context, PhoneEvidenceRequest) (PhoneEvidenceResult, error){"evaluate": issuer.Evaluate, "recover": issuer.Recover} {
		//glippy:ignore nil-context -- this test proves a nil context is rejected.
		if got, err := call(nil, issuanceRequest()); got != (PhoneEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
			t.Fatal(name, "nil context accepted", err)
		}
		if got, err := call(cancelled, issuanceRequest()); got != (PhoneEvidenceResult{}) || !errors.Is(err, context.Canceled) {
			t.Fatal(name, "cancelled context accepted", err)
		}
		if got, err := call(context.Background(), bad); got != (PhoneEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
			t.Fatal(name, "invalid request accepted", err)
		}
	}
}

// Recover conserves unknown when resolution fails, and refuses an execution
// built for another intent or carrying a record with a forged lookup digest,
// an issue time off the database microsecond, a reference naming another key
// version than the record, a reference that does not parse, or a signature
// that does not authenticate.
func TestEvidenceRecoverConservesUnknownAndRefusesForeignExecution(t *testing.T) {
	now := testContext().Now
	var answer func(EvidenceIntent) (EvidenceExecution, error)
	issuer, err := NewPhoneEvidenceIssuer(issuerConfig(t, &now, evidenceExecutor{resolve: func(_ context.Context, i EvidenceIntent) (EvidenceExecution, error) {
		return answer(i)
	}}))
	if err != nil {
		t.Fatal(err)
	}
	answer = func(EvidenceIntent) (EvidenceExecution, error) {
		return EvidenceExecution{}, errors.New("primary unavailable")
	}
	if got, err := issuer.Recover(context.Background(), issuanceRequest()); got.Outcome != EvidenceUnknown || !errors.Is(err, ErrEvidenceUnavailable) {
		t.Fatal("failed resolution was not unknown", got, err)
	}
	other, err := issuer.intent(issuanceRequest(), now)
	if err != nil {
		t.Fatal(err)
	}
	answer = func(EvidenceIntent) (EvidenceExecution, error) {
		return NewEvidenceExecution(other, EvidenceMissing, EvidenceRecord{})
	}
	if got, err := issuer.Recover(context.Background(), issuanceRequest()); got.Outcome != EvidenceUnknown || !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("foreign intent accepted", got, err)
	}
	_, issue, _ := preparedIssue(t)
	record, err := issue.Materialize(now)
	if err != nil {
		t.Fatal(err)
	}
	for name, forge := range map[string]func(*EvidenceRecord){
		"lookup digest":          func(r *EvidenceRecord) { r.EvidenceDigest[0] ^= 1 },
		"issued off microsecond": func(r *EvidenceRecord) { r.IssuedAt = r.IssuedAt.Add(time.Nanosecond) },
		"reference key version":  func(r *EvidenceRecord) { r.Reference.value = "re1.2." + r.Reference.value[len("re1.1."):] },
		"malformed reference":    func(r *EvidenceRecord) { r.Reference.value = "ce1." + r.Reference.value[len("re1."):] },
		"forged signature":       func(r *EvidenceRecord) { r.Reference.value = flipSignature(r.Reference.value) },
	} {
		forged := record
		forge(&forged)
		answer = func(i EvidenceIntent) (EvidenceExecution, error) {
			return EvidenceExecution{state: &evidenceExecution{intent: i, outcome: EvidenceCommitted, record: forged}}, nil
		}
		if got, err := issuer.Recover(context.Background(), issuanceRequest()); got.Outcome != EvidenceUnknown || !errors.Is(err, ErrInvalidEvidenceExecution) {
			t.Fatal("record with a forged "+name+" accepted", got, err)
		}
	}
}

// A native intent digests only under its own key version.
func TestEvidenceNativeIntentDigestIsKeyBound(t *testing.T) {
	issuer, issue, _ := preparedIssue(t)
	restored, err := issuer.RestoreIssue(issue.Prepared())
	if err != nil {
		t.Fatal(err)
	}
	other := EvidenceKey{version: 2, signing: [32]byte{7}, digest: [32]byte{8}}
	if intentDigest(restored.Intent(), other) != ([32]byte{}) {
		t.Fatal("native intent digested under another key version")
	}
}

// Evaluate conserves the first failure it meets after resolution: a foreign
// resolution, an expired deadline, a failed evaluation or carrier read, a
// cancelled context after the carrier, and a missing execution.
func TestEvidenceEvaluateConservesEachLaterFailure(t *testing.T) {
	type setup struct {
		name  string
		edit  func(*PhoneEvidenceIssuerConfig, *time.Time, context.CancelFunc)
		check func(PhoneEvidenceResult, error) bool
	}
	unknownInvalid := func(r PhoneEvidenceResult, err error) bool {
		return r.Outcome == EvidenceUnknown && errors.Is(err, ErrInvalidEvidenceExecution)
	}
	cancelled := func(r PhoneEvidenceResult, err error) bool {
		return r == (PhoneEvidenceResult{}) && errors.Is(err, context.Canceled)
	}
	// A deadline the issuer's own clock reaches before execution refuses with
	// no outcome; only a deadline after Resolve or Execute answers unknown.
	refusedAtDeadline := func(r PhoneEvidenceResult, err error) bool {
		return r == (PhoneEvidenceResult{}) && errors.Is(err, context.DeadlineExceeded)
	}
	rows := []setup{
		{"foreign resolution", func(c *PhoneEvidenceIssuerConfig, now *time.Time, _ context.CancelFunc) {
			var issuer PhoneEvidenceIssuer
			c.Executor = evidenceExecutor{resolve: func(context.Context, EvidenceIntent) (EvidenceExecution, error) {
				other, err := issuer.intent(issuanceRequest(), *now)
				if err != nil {
					t.Fatal(err)
				}
				return NewEvidenceExecution(other, EvidenceMissing, EvidenceRecord{})
			}}
			built, err := NewPhoneEvidenceIssuer(*c)
			if err != nil {
				t.Fatal(err)
			}
			issuer = built
		}, func(r PhoneEvidenceResult, err error) bool {
			return r == (PhoneEvidenceResult{}) && errors.Is(err, ErrInvalidEvidenceExecution)
		}},
		{"deadline after resolution", func(c *PhoneEvidenceIssuerConfig, now *time.Time, _ context.CancelFunc) {
			calls := 0
			// Reads: 1 start, 2 the check after resolution, 3 before
			// evaluation (issuance.go:574), which is the one that expires.
			c.Clock = func() time.Time {
				calls++
				if calls > 2 {
					return now.Add(c.Timeout)
				}
				return *now
			}
		}, refusedAtDeadline},
		{"cancelled during evaluation", func(c *PhoneEvidenceIssuerConfig, now *time.Time, cancel context.CancelFunc) {
			ec := countedConfig(t, now, counterStoreFunc(func(_ context.Context, command CounterCommand) (CounterResult, error) {
				return NewCounterResult(command, CounterCommitted, snapshotFor(command, 1))
			}))
			for i := range ec.Sources {
				ec.Sources[i].Version = "v1"
			}
			read := ec.Sources[0].Read
			ec.Sources[0].Read = func(ctx context.Context, x Context) (Signal, error) {
				cancel()
				return read(ctx, x)
			}
			e, err := NewEvaluator(ec)
			if err != nil {
				t.Fatal(err)
			}
			c.Evaluation = e
		}, cancelled},
		{"cancelled during carrier", func(c *PhoneEvidenceIssuerConfig, now *time.Time, cancel context.CancelFunc) {
			cc := carrierConfig(t, now)
			read := cc.Sources[0].Read
			cc.Sources[0].Read = func(ctx context.Context, r CarrierRequest) (CarrierObservation, error) {
				cancel()
				return read(ctx, r)
			}
			carrier, err := NewCarrierEvaluator(cc)
			if err != nil {
				t.Fatal(err)
			}
			c.Carrier = carrier
		}, cancelled},
		{"deadline after carrier", func(c *PhoneEvidenceIssuerConfig, now *time.Time, _ context.CancelFunc) {
			calls := 0
			// Reads: 1 start, 2 the check after resolution, 3 before
			// evaluation, 4 after the carrier (issuance.go:593), which expires.
			c.Clock = func() time.Time {
				calls++
				if calls > 3 {
					return now.Add(c.Timeout)
				}
				return *now
			}
		}, refusedAtDeadline},
		{"missing execution", func(c *PhoneEvidenceIssuerConfig, _ *time.Time, _ context.CancelFunc) {
			c.Executor = evidenceExecutor{resolve: missingEvidence, execute: func(_ context.Context, i EvidenceIssue) (EvidenceExecution, error) {
				return NewEvidenceExecution(i.Intent(), EvidenceMissing, EvidenceRecord{})
			}}
		}, unknownInvalid},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			now := testContext().Now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence, execute: func(context.Context, EvidenceIssue) (EvidenceExecution, error) {
				t.Fatal("executed after a failure")
				return EvidenceExecution{}, nil
			}})
			row.edit(&c, &now, cancel)
			issuer, err := NewPhoneEvidenceIssuer(c)
			if err != nil {
				t.Fatal(err)
			}
			got, err := issuer.Evaluate(ctx, issuanceRequest())
			if !row.check(got, err) {
				t.Fatal("failure not conserved", got.Outcome, err)
			}
		})
	}
}

// The carrier clock cancels the caller after the last carrier read, when
// Assess no longer checks the context: Evaluate refuses before issuing.
func TestEvidenceEvaluateRefusesCancellationAfterCarrierAssessment(t *testing.T) {
	now := testContext().Now
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence, execute: func(context.Context, EvidenceIssue) (EvidenceExecution, error) {
		t.Fatal("executed after cancellation")
		return EvidenceExecution{}, nil
	}})
	cc := carrierConfig(t, &now)
	calls := 0
	cc.Clock = func() time.Time {
		calls++
		if calls == len(cc.Sources)+1 {
			cancel()
		}
		return now
	}
	carrier, err := NewCarrierEvaluator(cc)
	if err != nil {
		t.Fatal(err)
	}
	c.Carrier = carrier
	issuer, err := NewPhoneEvidenceIssuer(c)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := issuer.Evaluate(ctx, issuanceRequest()); got != (PhoneEvidenceResult{}) || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation after the carrier was not refused", got.Outcome, err)
	}
}

// Preparation time is the issuer clock rounded up to the database
// microsecond, and the evidence expires at the carrier's earliest fact. An
// issuer time past that expiry, an expiry that truncates to the preparation
// time, or a rounded preparation time reaching the expiry each deny; a
// sub-microsecond issuer time within it issues at the rounded time.
func TestEvidencePreparationTimeAgainstCarrierExpiry(t *testing.T) {
	base := testContext().Now
	if base.Nanosecond()%1000 != 0 {
		t.Fatal("fixture time is not on the database microsecond")
	}
	rows := []struct {
		name      string
		expiresIn time.Duration
		prepareIn time.Duration
		committed bool
	}{
		{"sub-microsecond issuer time", 2 * time.Minute, time.Nanosecond, true},
		{"issuer time past carrier expiry", 1500 * time.Nanosecond, 2 * time.Microsecond, false},
		{"expiry truncates to preparation", 1500 * time.Nanosecond, time.Microsecond, false},
		{"rounded preparation reaches expiry", 1500 * time.Nanosecond, 500 * time.Nanosecond, false},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			now := base
			issueAt := base.Add(time.Microsecond)
			executed := false
			c := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence, execute: func(_ context.Context, i EvidenceIssue) (EvidenceExecution, error) {
				executed = true
				r, err := i.Materialize(issueAt)
				if err != nil {
					return EvidenceExecution{}, err
				}
				return NewEvidenceExecution(i.Intent(), EvidenceCommitted, r)
			}})
			cc := carrierConfig(t, &now)
			for i := range cc.Sources {
				read := cc.Sources[i].Read
				cc.Sources[i].Read = func(ctx context.Context, r CarrierRequest) (CarrierObservation, error) {
					o, err := read(ctx, r)
					o.ExpiresAt = base.Add(row.expiresIn)
					return o, err
				}
			}
			carrier, err := NewCarrierEvaluator(cc)
			if err != nil {
				t.Fatal(err)
			}
			c.Carrier = carrier
			// Reads 1-3 precede evaluation; read 4 is the preparation time.
			calls := 0
			c.Clock = func() time.Time {
				calls++
				if calls > 3 {
					return base.Add(row.prepareIn)
				}
				return base
			}
			issuer, err := NewPhoneEvidenceIssuer(c)
			if err != nil {
				t.Fatal(err)
			}
			got, err := issuer.Evaluate(context.Background(), issuanceRequest())
			if row.committed {
				if err != nil || got.Outcome != EvidenceCommitted || !got.Evidence.IssuedAt.Equal(issueAt) {
					t.Fatal("sub-microsecond preparation did not issue at the rounded time", got.Outcome, err)
				}
				return
			}
			if err != nil || got.Outcome != EvidenceDenied || executed {
				t.Fatal("preparation at or past the carrier expiry issued", got.Outcome, err)
			}
		})
	}
}

// A contributing signal that was fresh at evaluation but expires before the
// issuer prepares denies: preparation never outlives a fact it binds.
func TestEvidenceSignalExpiringBeforePreparationDenies(t *testing.T) {
	now := testContext().Now
	base := now
	c := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence, execute: func(context.Context, EvidenceIssue) (EvidenceExecution, error) {
		t.Fatal("executed with an expired signal")
		return EvidenceExecution{}, nil
	}})
	ec := countedConfig(t, &now, counterStoreFunc(func(_ context.Context, command CounterCommand) (CounterResult, error) {
		return NewCounterResult(command, CounterCommitted, snapshotFor(command, 1))
	}))
	for i := range ec.Sources {
		ec.Sources[i].Version = "v1"
		read := ec.Sources[i].Read
		ec.Sources[i].Read = func(ctx context.Context, x Context) (Signal, error) {
			s, err := read(ctx, x)
			s.ExpiresAt = base.Add(time.Microsecond)
			return s, err
		}
	}
	e, err := NewEvaluator(ec)
	if err != nil {
		t.Fatal(err)
	}
	c.Evaluation = e
	// Reads 1-3 precede evaluation; read 4 is the preparation time.
	calls := 0
	c.Clock = func() time.Time {
		calls++
		if calls > 3 {
			return base.Add(2 * time.Microsecond)
		}
		return base
	}
	issuer, err := NewPhoneEvidenceIssuer(c)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := issuer.Evaluate(context.Background(), issuanceRequest()); err != nil || got.Outcome != EvidenceDenied {
		t.Fatal("a signal expired at preparation issued", got.Outcome, err)
	}
}

// A deadline that expires after resolution was checked, while the issuer
// reads its clock, is returned before any counter or provider work. The
// bubble's fake time makes the expiry land exactly between the two checks.
func TestEvidenceEvaluateRefusesADeadlineReachedWhileReadingTheClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := testContext().Now
		c := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence, execute: func(context.Context, EvidenceIssue) (EvidenceExecution, error) {
			t.Fatal("executed after the deadline")
			return EvidenceExecution{}, nil
		}})
		calls := 0
		c.Clock = func() time.Time {
			calls++
			if calls == 2 {
				// The read after resolution outlasts the issuer's bound while
				// still reporting a time inside it.
				time.Sleep(c.Timeout + time.Second)
			}
			return now
		}
		issuer, err := NewPhoneEvidenceIssuer(c)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := issuer.Evaluate(context.Background(), issuanceRequest()); got != (PhoneEvidenceResult{}) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("a deadline reached while reading the clock was not returned", got.Outcome, err)
		}
	})
}

// flipSignature changes the first character of a reference's signature part,
// keeping it canonical base64url so only authenticity fails.
func flipSignature(value string) string {
	parts := strings.Split(value, ".")
	c := byte('A')
	if parts[3][0] == 'A' {
		c = 'B'
	}
	parts[3] = string(c) + parts[3][1:]
	return strings.Join(parts, ".")
}
