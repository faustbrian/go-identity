package delivery

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type notificationQueue struct {
	*processingQueue
	selected func(context.Context, ClaimRequest, NotificationRequest) (ClaimResult, error)
}

func (*notificationQueue) Backend() QueueBackend { return QueueBackendPostgreSQL }
func (q *notificationQueue) ClaimNotification(ctx context.Context, scope ClaimRequest, request NotificationRequest) (ClaimResult, error) {
	return q.selected(ctx, scope, request)
}

func TestNotificationWorkerUsesSelectedOwnerAndExistingCompletion(t *testing.T) {
	a := testAttempt()
	a.MessagePurpose = "notification"
	// This fixture represents the second invocation, not original admission.
	a.Generation = 2
	request := NotificationRequest{IntentID: a.IntentID, ExpectedGeneration: 1}
	scope := ClaimRequest{TenantID: a.TenantID, WorkerID: "notification-worker"}
	sent, completed := false, false
	q := &notificationQueue{processingQueue: &processingQueue{
		claim: func(context.Context, ClaimRequest) (ClaimResult, error) {
			t.Fatal("selected processing used ordinary Claim")
			return ClaimResult{}, nil
		},
		complete: func(ctx context.Context, r CompleteRequest) (CompleteResult, error) {
			if !sent || ctx.Err() != nil || r.IntentID != a.IntentID || r.Generation != 2 || r.WorkerID != scope.WorkerID || !r.Invoked || r.Result.State != StateAccepted {
				t.Fatal("selected processing lost original completion ownership")
			}
			completed = true
			return CompleteResult{State: StateAccepted, Commit: CommitCommitted}, nil
		},
	}, selected: func(ctx context.Context, gotScope ClaimRequest, got NotificationRequest) (ClaimResult, error) {
		if gotScope != scope || got != request {
			t.Fatal("selected owner received a different exact generation")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("selected claim was unbounded")
		}
		return ClaimResult{Claimed: true, Attempt: a, LeaseUntil: time.Now().UTC().Add(time.Second)}, nil
	}}
	w, err := NewWorker(DefaultConfig(), q, senderFunc(func(_ context.Context, got Attempt) (DeliveryResult, error) {
		if got != a {
			t.Fatal("Sender received changed notification")
		}
		sent = true
		return DeliveryResult{State: StateAccepted, ObservedAt: time.Now().UTC()}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.ProcessNotification(context.Background(), scope, request)
	if err != nil || !completed || !out.Claimed || out.IntentID != a.IntentID || out.Completion.State != StateAccepted {
		t.Fatal("selected notification did not reach ordinary completion", err)
	}
}

func TestNotificationWorkerSharesCapacityWithOrdinaryProcessing(t *testing.T) {
	a := testAttempt()
	a.Generation, a.MessagePurpose = 2, "notification"
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var ordinaryClaims atomic.Int32
	q := &notificationQueue{processingQueue: &processingQueue{
		claim: func(context.Context, ClaimRequest) (ClaimResult, error) {
			ordinaryClaims.Add(1)
			return ClaimResult{}, nil
		},
		complete: func(context.Context, CompleteRequest) (CompleteResult, error) {
			return CompleteResult{State: StateAccepted, Commit: CommitCommitted}, nil
		},
	}, selected: func(context.Context, ClaimRequest, NotificationRequest) (ClaimResult, error) {
		return ClaimResult{Claimed: true, Attempt: a, LeaseUntil: time.Now().UTC().Add(time.Second)}, nil
	}}
	config := DefaultConfig()
	config.SenderConcurrency = 1
	w, err := NewWorker(config, q, senderFunc(func(ctx context.Context, _ Attempt) (DeliveryResult, error) {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
			return DeliveryResult{}, ctx.Err()
		}
		return DeliveryResult{State: StateAccepted, ObservedAt: time.Now().UTC()}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	scope := ClaimRequest{TenantID: a.TenantID, WorkerID: "worker"}
	go func() {
		_, err := w.ProcessNotification(context.Background(), scope, NotificationRequest{IntentID: a.IntentID, ExpectedGeneration: 1})
		finished <- err
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, capacityErr := w.ProcessOne(ctx, scope)
	close(release)
	selectedErr := <-finished
	if !errors.Is(capacityErr, context.DeadlineExceeded) || ordinaryClaims.Load() != 0 || selectedErr != nil {
		t.Fatal("ordinary claim bypassed selected worker capacity", capacityErr, selectedErr)
	}
	if _, err := w.ProcessOne(context.Background(), scope); err != nil || ordinaryClaims.Load() != 1 {
		t.Fatal("selected processing did not release shared capacity", err)
	}
}

func TestNotificationWorkerCancellationPreservesUnknownCompletion(t *testing.T) {
	a := testAttempt()
	a.Generation, a.MessagePurpose = 2, "notification"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	completed := false
	q := &notificationQueue{processingQueue: &processingQueue{complete: func(ctx context.Context, r CompleteRequest) (CompleteResult, error) {
		if ctx.Err() != nil || !r.Invoked || r.Generation != 2 || r.Result.State != StateOutcomeUnknown {
			t.Fatal("selected cancellation discarded invoked unknown evidence")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("selected completion lacks bounded cleanup")
		}
		completed = true
		return CompleteResult{State: StateOutcomeUnknown, Commit: CommitCommitted}, nil
	}}, selected: func(context.Context, ClaimRequest, NotificationRequest) (ClaimResult, error) {
		return ClaimResult{Claimed: true, Attempt: a, LeaseUntil: time.Now().UTC().Add(time.Second)}, nil
	}}
	w, err := NewWorker(DefaultConfig(), q, senderFunc(func(context.Context, Attempt) (DeliveryResult, error) {
		cancel()
		return DeliveryResult{}, context.Canceled
	}))
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.ProcessNotification(ctx, ClaimRequest{TenantID: a.TenantID, WorkerID: "worker"}, NotificationRequest{IntentID: a.IntentID, ExpectedGeneration: 1})
	if !errors.Is(err, ErrOutcomeUnknown) || !completed || out.Completion.State != StateOutcomeUnknown || out.IntentID != a.IntentID {
		t.Fatal("selected cancellation did not retain original unknown recovery", err)
	}
}

func TestNotificationWorkerDoesNotSelectUnsupportedOrCancelledWork(t *testing.T) {
	q := &serviceQueue{backend: QueueBackendPostgreSQL}
	w, err := NewWorker(DefaultConfig(), q, senderFunc(func(context.Context, Attempt) (DeliveryResult, error) {
		t.Fatal("unsupported notification profile invoked sender")
		return DeliveryResult{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	scope := ClaimRequest{TenantID: "tenant", WorkerID: "worker"}
	request := NotificationRequest{IntentID: "ordinary-notification-1", ExpectedGeneration: 1}
	if _, err := w.ProcessNotification(context.Background(), scope, request); !errors.Is(err, ErrForbidden) {
		t.Fatal("unselected queue admitted explicit processing", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	selected := &notificationQueue{processingQueue: &processingQueue{}, selected: func(context.Context, ClaimRequest, NotificationRequest) (ClaimResult, error) {
		t.Fatal("cancelled call acquired selected work")
		return ClaimResult{}, nil
	}}
	w, err = NewWorker(DefaultConfig(), selected, senderFunc(func(context.Context, Attempt) (DeliveryResult, error) {
		t.Fatal("cancelled call invoked sender")
		return DeliveryResult{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.ProcessNotification(ctx, scope, request); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled call lost cancellation", err)
	}
}
