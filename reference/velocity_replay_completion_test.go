package reference

import (
	"context"
	"reflect"
	"testing"

	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestVelocityReplayCompletionSelectionAndHistory(t *testing.T) {
	ctx := context.Background()
	config := canonicalVelocityPublicationSelection()
	config.Velocity.PublicationLifecycle.ReplayCompletion = true
	selected, err := newVelocityPublicationLifecycle(config)
	if err != nil || selected == nil || !selected.replayCompletion {
		t.Fatal("replay completion selection lost", err)
	}
	// Retaining completion history requires the publication history it extends.
	retainOnly := StoreConfiguration{Velocity: VelocityStoreConfiguration{RetainReplayCompletionHistory: true}}
	if state, err := newVelocityPublicationLifecycle(retainOnly); err != risk.ErrInvalidPolicy || state != nil {
		t.Fatal("replay completion history retained without publication history", err)
	}

	state := &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}}
	stores := StoreSet{state: state}
	state.velocityPublication, err = newVelocityPublicationLifecycle(canonicalVelocityPublicationSelection())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stores.VelocityReplayCompletionMigrationSource().Load(ctx); err == nil {
		t.Fatal("publication without replay completion exported its migration authority")
	}
	state.velocityPublication = selected
	steps, err := stores.VelocityReplayCompletionMigrationSource().Load(ctx)
	if err != nil || len(steps) != 2 || steps[0].Version() != 1015 || steps[1].Version() != 1016 ||
		steps[0].TransactionMode() != migrations.TransactionModeDefault || steps[1].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("replay completion steps are not 1015 then the concurrent 1016 index", err)
	}
	state.velocityPublication = nil
	state.config.RetainPublicationLifecycleHistory, state.config.RetainReplayCompletionHistory = true, true
	retained, err := stores.VelocityReplayCompletionMigrationSource().Load(ctx)
	if err != nil || !reflect.DeepEqual(steps, retained) {
		t.Fatal("disabling runtime completion removed or rewrote installed history", err)
	}
}
