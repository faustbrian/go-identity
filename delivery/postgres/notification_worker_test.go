package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/delivery"
)

func TestNotificationWorkerRejectsUnselectedCompositionBeforeIO(t *testing.T) {
	request := delivery.NotificationRequest{IntentID: "ordinary-notification-1", ExpectedGeneration: 1}
	scope := delivery.ClaimRequest{TenantID: "tenant", WorkerID: "worker"}
	queue := &workerQueue{request: scope, store: &attemptStore{}}
	if out, err := queue.ClaimNotification(context.Background(), scope, request); !errors.Is(err, delivery.ErrForbidden) || out.Claimed {
		t.Fatal("unselected native composition reached leasing", err)
	}
	queue.store.notificationRetry = &notificationReconciliationRetry{}
	if out, err := queue.ClaimNotification(context.Background(), delivery.ClaimRequest{TenantID: "other", WorkerID: "worker"}, request); !errors.Is(err, delivery.ErrForbidden) || out.Claimed {
		t.Fatal("scope mismatch reached leasing", err)
	}
	if out, err := queue.ClaimNotification(context.Background(), scope, delivery.NotificationRequest{}); !errors.Is(err, delivery.ErrInvalidInput) || out.Claimed {
		t.Fatal("invalid selected generation reached leasing", err)
	}
	var worker *Worker
	if _, err := worker.ProcessNotification(context.Background(), request); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("zero native worker admitted processing", err)
	}
}
