package reference

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func canonicalVelocityPublicationSelection() StoreConfiguration {
	return StoreConfiguration{Velocity: VelocityStoreConfiguration{
		Tenants: []string{"AQEBAQEBAQEBAQEBAQEBAQ"},
		PublicationLifecycle: &VelocityPublicationLifecycleConfiguration{
			WorkerActorID: "AgICAgICAgICAgICAgICAg", PolicyID: "AwMDAwMDAwMDAwMDAwMDAw",
		},
	}}
}

func TestVelocityPublicationSelectionCopiesTrustedAttribution(t *testing.T) {
	config := canonicalVelocityPublicationSelection()
	selected, err := newVelocityPublicationLifecycle(config)
	if err != nil || selected == nil {
		t.Fatal("valid explicit worker selection rejected", err)
	}
	config.Velocity.PublicationLifecycle.WorkerActorID = "BAQEBAQEBAQEBAQEBAQEBA"
	config.Velocity.PublicationLifecycle.PolicyID = "BQUFBQUFBQUFBQUFBQUFBQ"
	if selected.workerActor != identity.SubjectID("AgICAgICAgICAgICAgICAg") || selected.policy != "AwMDAwMDAwMDAwMDAwMDAw" {
		t.Fatal("input mutation changed copied publication attribution")
	}
	if _, err := json.Marshal(config.Velocity.PublicationLifecycle); err == nil {
		t.Fatal("worker attribution configuration serialized")
	}
	if selected, err := newVelocityPublicationLifecycle(StoreConfiguration{}); err != nil || selected != nil {
		t.Fatal("omitted selection enabled publication lifecycle", err)
	}
	for _, alter := range []func(*StoreConfiguration){
		func(c *StoreConfiguration) { c.Velocity.PublicationLifecycle.WorkerActorID = "worker" },
		func(c *StoreConfiguration) { c.Velocity.PublicationLifecycle.PolicyID = "policy" },
		func(c *StoreConfiguration) { c.Velocity.Tenants[0] = "legacy-tenant" },
		func(c *StoreConfiguration) { c.DurableAdmission = &DurableAdmissionConfiguration{} },
	} {
		config := canonicalVelocityPublicationSelection()
		alter(&config)
		if selected, err := newVelocityPublicationLifecycle(config); err == nil || selected != nil {
			t.Fatal("invalid or wrong-lane attribution selected canonical publication")
		}
	}
}

func TestVelocityPublicationHistoryDoesNotRewriteLegacyAndSurvivesDisable(t *testing.T) {
	ctx := context.Background()
	state := &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}}
	stores := StoreSet{state: state}
	before, err := stores.MigrationSource().Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stores.VelocityPublicationLifecycleMigrationSource().Load(ctx); err == nil {
		t.Fatal("omitted lifecycle selection exported optional migration authority")
	}
	config := canonicalVelocityPublicationSelection()
	state.velocityPublication, err = newVelocityPublicationLifecycle(config)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := stores.VelocityPublicationLifecycleMigrationSource().Load(ctx)
	if err != nil || len(selected) != 3 {
		t.Fatal("selected expansion unavailable", err)
	}
	after, err := stores.MigrationSource().Load(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("opt-in rewrote permanent shared Kernel/risk history", err)
	}
	state.velocityPublication = nil
	state.config.RetainPublicationLifecycleHistory = true
	retained, err := stores.VelocityPublicationLifecycleMigrationSource().Load(ctx)
	if err != nil || !reflect.DeepEqual(selected, retained) {
		t.Fatal("disabling runtime selection removed or rewrote installed history", err)
	}
}
