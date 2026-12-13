package reference

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestDirectoryUserInventoryDriftRequiresLiveSelection(t *testing.T) {
	t.Parallel()
	for _, worker := range []*DirectoryUserApplyService{nil, {}} {
		report, err := worker.ObserveInventoryDrift(t.Context(), ssopg.DirectoryUserInventoryDriftRequest{})
		if !reflect.DeepEqual(report, ssopg.DirectoryUserInventoryDrift{}) || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("an absent User worker disclosed inventory drift", err)
		}
	}
	if worker, err := (FeatureSet{}).DirectoryUserApply(); worker != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("a zero feature set exposed a User inventory worker", err)
	}
	if worker, err := (FeatureSet{state: &storeState{features: &featureState{composed: true}}}).DirectoryUserApply(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default feature selection exposed a User inventory worker", err)
	}
	for _, test := range []struct {
		name  string
		state *storeState
	}{
		{"uninitialized", &storeState{features: &featureState{composed: true}}},
		{"closed", &storeState{closed: true, features: &featureState{composed: true, ready: true}}},
		{"missing current tenant", &storeState{lifetime: context.Background(), features: &featureState{composed: true, ready: true, timeout: time.Second}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			worker := &DirectoryUserApplyService{state: test.state, tenant: "selected-tenant", executor: new(ssopg.DirectoryUserSyncService)}
			report, err := worker.ObserveInventoryDrift(t.Context(), ssopg.DirectoryUserInventoryDriftRequest{})
			if !reflect.DeepEqual(report, ssopg.DirectoryUserInventoryDrift{}) || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("an unavailable graph or tenant disclosed inventory drift", err)
			}
			if test.state.active != 0 {
				t.Fatal("inventory drift retained a graph operation after its lifecycle gate denied access")
			}
		})
	}
}
