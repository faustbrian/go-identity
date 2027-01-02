package risk

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// committedUse issues phone evidence under the configured keys and prechecks
// one use of it.
func committedUse(t *testing.T, keys []EvidenceKey, clock func() time.Time) (PhoneEvidenceIssuer, PhoneEvidenceRequest, EvidenceUseRequest, PreparedEvidenceUse) {
	t.Helper()
	now := testContext().Now
	var record EvidenceRecord
	config := issuerConfig(t, &now, evidenceExecutor{resolve: func(_ context.Context, i EvidenceIntent) (EvidenceExecution, error) {
		if record.Reference.value != "" {
			return NewEvidenceExecution(i, EvidenceCommitted, record)
		}
		return NewEvidenceExecution(i, EvidenceMissing, EvidenceRecord{})
	}, execute: func(_ context.Context, issue EvidenceIssue) (EvidenceExecution, error) {
		var err error
		record, err = issue.Materialize(now)
		if err != nil {
			return EvidenceExecution{}, err
		}
		return NewEvidenceExecution(issue.Intent(), EvidenceCommitted, record)
	}})
	if keys != nil {
		config.Keys = keys
	}
	issuer, err := NewPhoneEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	original := issuanceRequest()
	if _, err := issuer.Evaluate(context.Background(), original); err != nil {
		t.Fatal(err)
	}
	request := EvidenceUseRequest{CommandID: "AgICAgICAgICAgICAgICAg", Actor: "phone-service", Recovery: original.Recovery, Reference: record.Reference}
	use, err := issuer.PrecheckUse(context.Background(), original, request, record)
	if err != nil {
		t.Fatal(err)
	}
	if clock != nil {
		issuer.state.clock = clock
	}
	return issuer, original, request, use.Prepared()
}

// A use issued under the newest of several keys rechecks under that key, and
// the zero claim validates nothing.
func TestEvidenceUseRechecksUnderItsOwnKeyAmongSeveral(t *testing.T) {
	older, err := NewEvidenceKey(1, bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	newer, err := NewEvidenceKey(2, bytes.Repeat([]byte{0x43}, 32), bytes.Repeat([]byte{0x44}, 32))
	if err != nil {
		t.Fatal(err)
	}
	issuer, original, _, prepared := committedUse(t, []EvidenceKey{older, newer}, nil)
	if prepared.Binding.KeyVersion != 2 {
		t.Fatal("fixture: the use was not issued under the newest key")
	}
	if claim, err := issuer.RecheckUse(original, prepared, testContext().Now); err != nil || claim.Prepared() != prepared {
		t.Fatal("the use did not recheck under its own key", err)
	}
	if err := (EvidenceUseClaim{}).Validate(testContext().Now); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("the zero claim validated", err)
	}
}

// Use preparation refuses an original request it cannot rebuild, and
// cancellation arriving at its final clock read.
func TestEvidencePrepareUseRefusals(t *testing.T) {
	issuer, original, request, _ := committedUse(t, nil, nil)
	bad := original
	bad.Actor = ""
	if got, err := issuer.PrepareUse(context.Background(), bad, request); got.state != nil || !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Fatal("use prepared from an unbuildable original", err)
	}
	now := testContext().Now
	total := 0
	issuer.state.clock = func() time.Time {
		total++
		return now
	}
	if _, err := issuer.PrepareUse(context.Background(), original, request); err != nil {
		t.Fatal("fixture: use preparation failed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	issuer.state.clock = func() time.Time {
		calls++
		if calls == total {
			cancel()
		}
		return now
	}
	if got, err := issuer.PrepareUse(ctx, original, request); got.state != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation at the final clock read admitted the use", err)
	}
}
