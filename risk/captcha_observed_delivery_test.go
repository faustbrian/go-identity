package risk

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

type captchaReviewSink struct {
	append func(context.Context, audit.Record) (audit.AppendResult, error)
}

func (s captchaReviewSink) Append(ctx context.Context, record audit.Record) (audit.AppendResult, error) {
	return s.append(ctx, record)
}
func (s captchaReviewSink) AppendBatch(ctx context.Context, records []audit.Record) (audit.BatchResult, error) {
	result := audit.BatchResult{}
	for _, record := range records {
		item, err := s.Append(ctx, record)
		if err != nil {
			return result, err
		}
		result.Results = append(result.Results, item)
	}
	return result, nil
}

type captchaReviewBuffer struct{ captchaReviewSink }

func (captchaReviewBuffer) BufferLimits() audit.BufferLimits {
	return audit.BufferLimits{MaxRecords: 1, MaxBytes: 16384, MaxBatchRecords: 1}
}

func captchaObservedReviewFixture(t *testing.T, observation CaptchaObservationConfig) (*ObservedCaptchaEvidenceIssuer, CaptchaEvidenceIntent, CaptchaAuditAttribution, *int) {
	t.Helper()
	now := testContext().Now
	verifications := new(int)
	executor := captchaExecutor{resolve: captchaMissing, execute: func(context.Context, CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
		t.Fatal("rejected verification reached native issuance")
		return CaptchaEvidenceExecution{}, nil
	}}
	config := captchaIssuerConfig(t, &now, executor)
	verify := config.Verify
	config.Verify = func(ctx context.Context, r CaptchaVerificationRequest) (CaptchaObservation, error) {
		*verifications++
		fact, err := verify(ctx, r)
		fact.Outcome, fact.ExpiresAt = CaptchaRejected, time.Time{}
		return fact, err
	}
	issuer, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := NewObservedCaptchaEvidenceIssuer(issuer, observation)
	if err != nil {
		t.Fatal(err)
	}
	command := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	binding := captchaFlowInput()
	binding.Tenant, binding.AnonymousFlow, binding.PreAuthTransaction, binding.ChallengeID = string(command), string(command), string(command), string(command)
	flow, err := NewFlowContext(binding)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := issuer.Prepare(CaptchaEvidenceRequest{CommandID: string(command), Flow: flow}, []byte("synthetic-review-token"))
	if err != nil {
		t.Fatal(err)
	}
	attribution := CaptchaAuditAttribution{Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, CorrelationID: command, PolicyID: string(command), PolicyVersion: 3}
	return observed, intent, attribution, verifications
}

func TestObservedCaptchaBufferRejectionRetainsPrimaryAmbiguity(t *testing.T) {
	var primaryRecord, bufferRecord audit.Record
	var loss *CaptchaAuditError
	primary := captchaReviewSink{append: func(_ context.Context, r audit.Record) (audit.AppendResult, error) {
		primaryRecord = r
		return audit.AppendResult{}, audit.NewAppendError(audit.AppendUnknown, errors.New("synthetic-primary-diagnostic"))
	}}
	buffer := captchaReviewBuffer{captchaReviewSink{append: func(_ context.Context, r audit.Record) (audit.AppendResult, error) {
		bufferRecord = r
		return audit.AppendResult{}, audit.NewAppendError(audit.AppendRejected, errors.New("synthetic-buffer-diagnostic"))
	}}}
	observed, intent, attribution, verifications := captchaObservedReviewFixture(t, CaptchaObservationConfig{
		Delivery: audit.RecorderConfig{Sink: primary, Mode: audit.DeliveryDurableBuffer, Buffer: buffer, RecoveryTimeout: time.Second}, AuditTimeout: time.Second,
		OnLoss: func(_ context.Context, failure *CaptchaAuditError) error { loss = failure; return nil },
	})
	result, err := observed.Issue(context.Background(), intent, []byte("synthetic-review-token"), attribution)
	var failure *CaptchaAuditError
	if !errors.Is(err, ErrCaptchaAuditUnavailable) || !errors.As(err, &failure) || result.Outcome != EvidenceDenied || result.Evidence.Reference.Reveal() != "" || *verifications != 1 {
		t.Fatal("failed primary/buffer delivery changed denial or lost loss custody", err)
	}
	if primaryRecord.ID() == "" || primaryRecord.ID() != bufferRecord.ID() || failure.Record().ID() != primaryRecord.ID() || loss != failure || failure.CommandID() != identity.CommandID(intent.state.request.CommandID) {
		t.Fatal("audit recovery rebuilt the record or lost original command custody")
	}
	if failure.AppendOutcome() != audit.AppendUnknown || loss.AppendOutcome() != audit.AppendUnknown {
		t.Fatal("rejected fallback erased possible primary commitment")
	}
}

func TestObservedCaptchaDetachedAuditRetainsCallerCancellation(t *testing.T) {
	for _, scenario := range []string{"cancel-during-primary", "deadline-during-primary", "cancel-during-loss"} {
		t.Run(scenario, func(t *testing.T) {
			caller, cancel := context.WithCancel(context.Background())
			if scenario == "deadline-during-primary" {
				cancel()
				caller, cancel = context.WithTimeout(context.Background(), 25*time.Millisecond)
			}
			defer cancel()
			appends, losses := 0, 0
			var original audit.Record
			primary := captchaReviewSink{append: func(ctx context.Context, r audit.Record) (audit.AppendResult, error) {
				appends++
				original = r
				if scenario == "cancel-during-loss" {
					return audit.AppendResult{}, audit.NewAppendError(audit.AppendUnknown, errors.New("synthetic-loss"))
				}
				if scenario == "deadline-during-primary" {
					<-caller.Done()
				} else {
					cancel()
				}
				if ctx.Err() != nil {
					t.Fatal("terminal delivery incorrectly inherited caller cancellation")
				}
				return audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted}, nil
			}}
			observed, intent, attribution, verifications := captchaObservedReviewFixture(t, CaptchaObservationConfig{Delivery: audit.RecorderConfig{Sink: primary, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second, OnLoss: func(ctx context.Context, f *CaptchaAuditError) error {
				losses++
				cancel()
				if ctx.Err() != nil || f.Record().ID() != original.ID() {
					t.Fatal("loss handoff did not retain bounded original custody")
				}
				return nil
			}})
			result, err := observed.Issue(caller, intent, []byte("synthetic-review-token"), attribution)
			if result.Outcome != EvidenceDenied || result.Evidence.Reference.Reveal() != "" || appends != 1 || *verifications != 1 {
				t.Fatal("detached delivery changed original denial")
			}
			want := context.Canceled
			if scenario == "deadline-during-primary" {
				want = context.DeadlineExceeded
			}
			if !errors.Is(err, want) {
				t.Fatal("caller cancellation during detached audit was discarded", err)
			}
			if scenario == "cancel-during-loss" {
				var failure *CaptchaAuditError
				if !errors.Is(err, ErrCaptchaAuditUnavailable) || !errors.As(err, &failure) || losses != 1 || failure.Record().ID() != original.ID() {
					t.Fatal("joining caller cancellation discarded audit failure", err)
				}
			} else if errors.Is(err, ErrCaptchaAuditUnavailable) || losses != 0 {
				t.Fatal("acknowledged audit became loss because the caller cancelled", err)
			}
		})
	}
}
