package delivery

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// A zero or nil Worker refuses work instead of panicking.
func TestZeroWorkerRefusesWork(t *testing.T) {
	scope := ClaimRequest{TenantID: "tenant", WorkerID: "worker-1"}
	notice := NotificationRequest{IntentID: "synthetic-intent-0001", ExpectedGeneration: 1}
	for _, w := range []*Worker{nil, {}} {
		if _, err := w.ProcessOne(context.Background(), scope); err != ErrInvalidInput {
			t.Fatal("a zero worker processed", err)
		}
		if _, err := w.ProcessNotification(context.Background(), scope, notice); err != ErrInvalidInput {
			t.Fatal("a zero worker processed a notification", err)
		}
	}
}

func notificationWorker(t *testing.T, selected func(context.Context, ClaimRequest, NotificationRequest) (ClaimResult, error)) *Worker {
	t.Helper()
	q := &notificationQueue{processingQueue: &processingQueue{
		claim: func(context.Context, ClaimRequest) (ClaimResult, error) { return ClaimResult{}, nil },
		complete: func(context.Context, CompleteRequest) (CompleteResult, error) {
			t.Fatal("a refused notification claim reached completion")
			return CompleteResult{}, nil
		},
	}, selected: selected}
	w, err := NewWorker(DefaultConfig(), q, senderFunc(func(context.Context, Attempt) (DeliveryResult, error) {
		t.Fatal("a refused notification claim reached the Sender")
		return DeliveryResult{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// A notification target must name a safe intent and a generation that can
// advance; the selected owner's errors keep their stable class, and a claim
// for another intent, generation or purpose is refused before sending.
func TestProcessNotificationRefusesMalformedTargetsAndClaims(t *testing.T) {
	scope := ClaimRequest{TenantID: "tenant", WorkerID: "worker-1"}
	request := NotificationRequest{IntentID: "synthetic-intent-0001", ExpectedGeneration: 1}
	for _, bad := range []NotificationRequest{
		{IntentID: "short", ExpectedGeneration: 1},
		{IntentID: request.IntentID},
		{IntentID: request.IntentID, ExpectedGeneration: ^uint32(0)},
	} {
		if bad.Validate() != ErrInvalidInput {
			t.Fatal("a malformed notification target validated", bad.IntentID, bad.ExpectedGeneration)
		}
	}
	var answer ClaimResult
	var answerErr error
	w := notificationWorker(t, func(context.Context, ClaimRequest, NotificationRequest) (ClaimResult, error) {
		return answer, answerErr
	})
	for _, c := range []struct{ err, want error }{{ErrConflict, ErrConflict}, {ErrForbidden, ErrForbidden}, {errOpaqueAdapter, ErrUnavailable}} {
		answerErr = c.err
		if _, err := w.ProcessNotification(context.Background(), scope, request); err != c.want {
			t.Fatalf("claim error %v classified as %v", c.err, err)
		}
	}
	answerErr = nil
	a := testAttempt()
	a.IntentID, a.Generation, a.MessagePurpose = request.IntentID, 2, "notification"
	for _, mutate := range []func(*Attempt){
		func(a *Attempt) { a.IntentID = "synthetic-intent-0002" },
		func(a *Attempt) { a.Generation = 3 },
		func(a *Attempt) { a.MessagePurpose = "" },
	} {
		claimed := a
		mutate(&claimed)
		answer = ClaimResult{Claimed: true, Attempt: claimed, LeaseUntil: time.Now().UTC().Add(time.Second)}
		if out, err := w.ProcessNotification(context.Background(), scope, request); err != ErrInvalidInput || out.Claimed {
			t.Fatal("a mismatched notification claim was sent", err)
		}
	}
}

// Claim and completion shapes are checked before they are trusted.
func TestClaimAndCompletionShapes(t *testing.T) {
	if (ClaimRequest{TenantID: "tenant"}).Validate() != ErrInvalidInput || (ClaimRequest{WorkerID: "worker"}).Validate() != ErrInvalidInput {
		t.Fatal("a claim scope without tenant or worker validated")
	}
	if (ClaimResult{}).Validate(ClaimRequest{}) != ErrInvalidInput {
		t.Fatal("a claim validated against an invalid scope")
	}
	if (CompleteResult{State: StateAttempting, Commit: CommitCommitted}).Validate() != ErrInvalidInput {
		t.Fatal("a committed completion left the attempt attempting")
	}
	if (CompleteResult{State: StateAttempting, Commit: CommitUnknown}).Validate() != nil {
		t.Fatal("an unknown completion of an attempting attempt was refused")
	}
	if (DeliveryResult{State: StateAccepted, ObservedAt: time.Now().UTC(), ProviderReference: "bad\nreference"}).Validate() != ErrInvalidInput {
		t.Fatal("a non-printable provider reference validated")
	}
}

// An ordinary worker rejects a malformed scope before claiming.
func TestWorkerRefusesMalformedScope(t *testing.T) {
	w := notificationWorker(t, nil)
	if _, err := w.ProcessOne(context.Background(), ClaimRequest{TenantID: "tenant"}); err != ErrInvalidInput {
		t.Fatal("a claim without a worker ID ran", err)
	}
}

// flipContext reports cancellation from its after-th Err call on, which
// models a caller cancelling between two of a call's checks.
type flipContext struct {
	context.Context
	mu    sync.Mutex
	after int
	calls int
}

func (c *flipContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.calls >= c.after {
		return context.Canceled
	}
	return nil
}

// Cancellation observed after the work but before the answer wins over the
// answer, so a cancelled caller never acts on a result it gave up on.
// after: 2 cancels at each call's second ctx.Err check: AvailableLocales'
// check after collecting the sorted locales, and Decide's check after
// planning. Both calls check once on entry first.
func TestLateCancellationWinsOverTheAnswer(t *testing.T) {
	renderer, err := NewTemplateRenderer([]Template{plainTemplate()})
	if err != nil {
		t.Fatal(err)
	}
	template := plainTemplate()
	if _, err := renderer.AvailableLocales(&flipContext{Context: context.Background(), after: 2}, template.ID, template.Version, template.Channel); !errors.Is(err, context.Canceled) {
		t.Fatal("locales were returned after cancellation", err)
	}
	policy, err := NewCompletionPolicy(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Decide(&flipContext{Context: context.Background(), after: 2}, CompletionSnapshot{}, DeliveryResult{}); !errors.Is(err, context.Canceled) {
		t.Fatal("a completion decision was returned after cancellation", err)
	}
}
