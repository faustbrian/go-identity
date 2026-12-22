package reference

import (
	"context"
	"reflect"
	"testing"

	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestVelocityUnavailableLifecycleSelectionAndHistory(t *testing.T) {
	ctx := context.Background()
	config := canonicalVelocityPublicationSelection()
	config.Velocity.PublicationLifecycle.UnavailableLifecycle = true
	selected, err := newVelocityPublicationLifecycle(config)
	if err != nil || selected == nil || !selected.unavailableLifecycle {
		t.Fatal("unavailable lifecycle selection lost", err)
	}
	// Retaining withdrawal history requires the publication history it extends.
	retainOnly := StoreConfiguration{Velocity: VelocityStoreConfiguration{RetainUnavailableLifecycleHistory: true}}
	if state, err := newVelocityPublicationLifecycle(retainOnly); err != risk.ErrInvalidPolicy || state != nil {
		t.Fatal("unavailable lifecycle history retained without publication history", err)
	}

	state := &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}}
	stores := StoreSet{state: state}
	state.velocityPublication, err = newVelocityPublicationLifecycle(canonicalVelocityPublicationSelection())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stores.VelocityUnavailableLifecycleMigrationSource().Load(ctx); err == nil {
		t.Fatal("publication without unavailable lifecycle exported its migration authority")
	}
	state.velocityPublication = selected
	steps, err := stores.VelocityUnavailableLifecycleMigrationSource().Load(ctx)
	if err != nil || len(steps) != 2 || steps[0].Version() != 1017 || steps[1].Version() != 1018 ||
		steps[0].TransactionMode() != migrations.TransactionModeDefault || steps[1].TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("unavailable lifecycle steps are not 1017 then its 1018 validation", err)
	}
	state.velocityPublication = nil
	state.config.RetainPublicationLifecycleHistory, state.config.RetainUnavailableLifecycleHistory = true, true
	retained, err := stores.VelocityUnavailableLifecycleMigrationSource().Load(ctx)
	if err != nil || !reflect.DeepEqual(steps, retained) {
		t.Fatal("disabling runtime withdrawal removed or rewrote installed history", err)
	}
}
