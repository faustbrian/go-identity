package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
)

func TestDeliveryNotificationProcessingRequiresLiveReadyGraph(t *testing.T) {
	request := delivery.NotificationRequest{IntentID: "ordinary-notification-1", ExpectedGeneration: 1}
	for _, testcase := range []struct {
		name  string
		state *storeState
	}{
		{"zero", nil},
		{"uncomposed", &storeState{features: &featureState{}}},
		{"not-ready", &storeState{features: &featureState{composed: true}}},
		{"closed", &storeState{closed: true, features: &featureState{composed: true, ready: true}}},
	} {
		t.Run(testcase.name, func(t *testing.T) {
			out, err := (WorkerSet{state: testcase.state}).ProcessDeliveryNotification(t.Context(), 0, request)
			if out != (delivery.ProcessResult{}) || err == nil {
				t.Fatal("unavailable graph admitted notification processing", err)
			}
			if testcase.state == nil {
				if !errors.As(err, new(identity.InvalidInputError)) {
					t.Fatal("zero graph changed the existing entry error", err)
				}
			} else if !errors.As(err, new(identity.UnavailableError)) || testcase.state.active != 0 {
				t.Fatal("unavailable graph retained activity or lost denial", err)
			}
		})
	}
}

func TestDeliveryNotificationProcessingSharesGraphBudgetAndReleasesIt(t *testing.T) {
	state := &storeState{lifetime: context.Background(), features: &featureState{
		composed: true, ready: true, timeout: time.Second, deliverySlots: make(chan struct{}, 1),
	}}
	workers := WorkerSet{state: state, delivery: []*deliverypg.Worker{{}}}
	request := delivery.NotificationRequest{IntentID: "ordinary-notification-1", ExpectedGeneration: 1}
	state.features.deliverySlots <- struct{}{}
	for _, process := range []func(context.Context) (delivery.ProcessResult, error){
		func(ctx context.Context) (delivery.ProcessResult, error) {
			return workers.ProcessDeliveryNotification(ctx, 0, request)
		},
		func(ctx context.Context) (delivery.ProcessResult, error) { return workers.ProcessDeliveryOne(ctx, 0) },
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		out, err := process(ctx)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || out != (delivery.ProcessResult{}) || state.active != 0 || len(state.features.deliverySlots) != 1 {
			t.Fatal("worker bypassed shared capacity or stranded graph activity", err)
		}
	}
	<-state.features.deliverySlots
	// An invalid opaque native owner returns its own error without IO. This
	// observes forwarding and release, not a live PostgreSQL processing claim.
	out, err := workers.ProcessDeliveryNotification(t.Context(), 0, request)
	if !errors.Is(err, delivery.ErrInvalidInput) || out != (delivery.ProcessResult{}) || state.active != 0 || len(state.features.deliverySlots) != 0 {
		t.Fatal("native refusal lost its result or leaked the shared slot", err)
	}
	if _, err := workers.ProcessDeliveryNotification(t.Context(), -1, request); !errors.As(err, new(identity.InvalidInputError)) || state.active != 0 {
		t.Fatal("invalid worker index acquired retained capacity", err)
	}
	state.closed = true
	if _, err := workers.ProcessDeliveryNotification(t.Context(), 0, request); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retained worker escaped graph closure", err)
	}
}

func TestDeliveryNotificationProcessingPreservesNativeSelection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		c, deps, config := notificationRetryGraphFixture(t)
		if selected {
			c.Delivery.Enqueue.ReceiptTracking = true
			c.Delivery.Enqueue.Reconciliation = &deliverypg.ReconciliationConfig{Timeout: time.Second, Concurrency: 1, Providers: []deliverypg.ReconciliationProvider{{TenantID: notificationRetryTestTenant, ProviderConfigVersion: 1, ActorID: "lookup-service", Querier: notificationRetryNoCallQuerier{}, NotificationRetry: &deliverypg.NotificationRetryProfile{TemplateID: "notice", TemplateVersion: 1, ProviderIdempotencyContract: notificationRetryTestContract}}}}
			config.ProviderIdempotencyContract = notificationRetryTestContract
		}
		stores, err := ComposeStores(c, deps)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := stores.Close(context.Background()); err != nil {
				t.Error(err)
			}
		})
		providers, err := ComposeProviders(stores)
		if err != nil {
			t.Fatal(err)
		}
		workers, err := ComposeWorkers(stores, providers, config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ComposeFeatures(stores, providers, workers); err != nil {
			t.Fatal(err)
		}
		request := delivery.NotificationRequest{IntentID: "ordinary-notification-1", ExpectedGeneration: 1}
		if _, err := workers.ProcessDeliveryNotification(t.Context(), 0, request); !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("uninitialized graph reached the native worker", err)
		}
		// Only the Reference gate is opened in this offline unit fixture. The
		// real native owner remains uninitialized and must refuse before IO.
		stores.state.features.ready = true
		want := delivery.ErrForbidden
		if selected {
			want = delivery.ErrUnavailable
		}
		out, err := workers.ProcessDeliveryNotification(t.Context(), 0, request)
		if !errors.Is(err, want) || out != (delivery.ProcessResult{}) || stores.state.active != 0 || len(stores.state.features.deliverySlots) != 0 {
			t.Fatal("Reference replaced native selection/startup authority or leaked capacity", err)
		}
	}
}

func TestDeliveryNotificationProcessingStopsWaitingWhenGraphLifetimeEnds(t *testing.T) {
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	state := &storeState{lifetime: lifetime, features: &featureState{
		composed: true, ready: true, timeout: time.Second, deliverySlots: make(chan struct{}, 1),
	}}
	state.features.deliverySlots <- struct{}{}
	workers := WorkerSet{state: state, delivery: []*deliverypg.Worker{{}}}
	cancel()
	out, err := workers.ProcessDeliveryNotification(t.Context(), 0, delivery.NotificationRequest{IntentID: "ordinary-notification-1", ExpectedGeneration: 1})
	if !errors.Is(err, context.Canceled) || out != (delivery.ProcessResult{}) || state.active != 0 || len(state.features.deliverySlots) != 1 {
		t.Fatal("ended graph lifetime retained a selected waiter or released another call's capacity", err)
	}
}
