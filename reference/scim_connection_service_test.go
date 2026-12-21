package reference

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedSCIMConnectionServiceRequiresSelectedLiveGraph(t *testing.T) {
	for _, features := range []FeatureSet{{}, {state: &storeState{closed: true}}, {state: &storeState{features: &featureState{composed: true}}}} {
		if service, err := features.ManagedSCIMConnectionService(organization.Authentication{}); err == nil || service != nil {
			t.Fatal("unselected graph exposed managed connection authority")
		}
		if service, err := features.ManagedSCIMConnectionServiceWithCookieReconciliation(organization.Authentication{}, ManagedSCIMConnectionCookieBinding{}); err == nil || service != nil {
			t.Fatal("unselected graph exposed cookie reconciliation")
		}
	}
}

func TestManagedSCIMConnectionServiceRetainedHandleHonorsGraphClose(t *testing.T) {
	ctx := context.Background()
	_, cancel := context.WithCancel(ctx)
	defer cancel()
	drained := make(chan struct{})
	close(drained)
	state := &storeState{durable: true, cancel: cancel, drained: drained}
	service := &managedSCIMConnectionService{state: state}
	if err := (StoreSet{state: state}).Close(ctx); err != nil {
		t.Fatal("close original graph", err)
	}
	_, create := service.ConnectionCreate(ctx, scim.ConnectionCreateRequest{})
	_, get := service.ConnectionGet(ctx, scim.ConnectionGetRequest{})
	_, list := service.ConnectionList(ctx, scim.ConnectionListRequest{})
	_, update := service.ConnectionUpdate(ctx, scim.ConnectionUpdateRequest{})
	_, rotate := service.ConnectionRotate(ctx, scim.ConnectionRotateRequest{})
	_, revoke := service.ConnectionTokenRevoke(ctx, scim.ConnectionTokenRevokeRequest{})
	_, deletion := service.ConnectionDelete(ctx, scim.ConnectionDeleteRequest{})
	_, reconcile := service.ConnectionReconcile(ctx, scim.ConnectionReconcileRequest{})
	for _, err := range []error{create, get, list, update, rotate, revoke, deletion, reconcile} {
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) {
			t.Fatal("retained connection handle bypassed graph closure", err)
		}
	}
}
