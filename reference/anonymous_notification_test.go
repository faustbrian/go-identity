package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
)

func TestAnonymousNotificationRetainsGraphSelectionTenantAndLifetime(t *testing.T) {
	hook := func(context.Context, anonymous.UpgradeRecord) error {
		t.Fatal("inactive or unselected graph invoked an upgrade hook")
		return nil
	}
	request := anonymous.UpgradeRecoveryRequest{Recovery: identity.RecoveryQuery{TenantID: "tenant-a"}}
	var zero AnonymousService
	if _, err := zero.NotifyUpgrade(t.Context(), request, hook); err == nil {
		t.Fatal("zero graph admitted notification")
	}
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	state := &storeState{lifetime: lifetime, cancel: cancel, tenants: map[string]*tenantRecovery{"tenant-a": {}}, features: &featureState{composed: true, timeout: time.Second, anonymous: &anonymousState{}}}
	owner := &AnonymousService{state: state}
	if _, err := owner.NotifyUpgrade(t.Context(), request, hook); err == nil || state.active != 0 {
		t.Fatal("uninitialized graph admitted notification or retained work")
	}
	state.features.ready = true
	if _, err := owner.NotifyUpgrade(t.Context(), request, hook); err == nil || state.active != 0 {
		t.Fatal("unselected upgrade admitted notification or retained work")
	}
	foreign := request
	foreign.Recovery.TenantID = "foreign"
	if _, err := owner.NotifyUpgrade(t.Context(), foreign, hook); err == nil || state.active != 0 {
		t.Fatal("foreign tenant admitted notification or retained work")
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := owner.NotifyUpgrade(ctx, request, hook); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled notification lost caller cancellation", err)
	}
	state.closed = true
	if _, err := owner.NotifyUpgrade(t.Context(), request, hook); err == nil || state.active != 0 {
		t.Fatal("closed graph admitted notification or retained work")
	}
}
