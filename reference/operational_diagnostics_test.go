package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
)

func TestReferenceOperationalDiagnosticsComposesRetainedLimits(t *testing.T) {
	config, dependencies, features := serverFixture(t)
	config.Profile = PostgresOnly
	config.Workers.MaxConcurrency = 9
	const privateMarker = "synthetic-private-operational-diagnostics"
	config.ProviderConfiguration = []ProviderConfig{{Name: privateMarker, Issuer: privateMarker, SecretReference: privateMarker}}
	features.state.durable = true
	// This synthetic graph models the retained delivery owner. An occupied slot
	// must not affect its configured capacity or be claimed by diagnostics.
	slots := make(chan struct{}, 3)
	slots <- struct{}{}
	features.state.features.workers = true
	features.state.features.delivery = &deliverypg.EnqueueService{}
	features.state.features.deliveryWorkers = []*deliverypg.Worker{{}, {}}
	features.state.features.deliverySlots = slots
	server, err := NewServer(config, dependencies, features)
	if err != nil {
		t.Fatal(err)
	}
	stores := StoreSet{state: features.state}
	workers := WorkerSet{state: features.state}
	wantPool, hasPool := stores.PostgreSQLMetadata()
	wantWorkers, hasWorkers := workers.DeliveryMetadata()
	if !hasPool || wantPool != (PostgreSQLMetadata{PoolOpen: 10}) || !hasWorkers || wantWorkers != (DeliveryWorkerMetadata{DeliveryEnabled: true, GraphSenderConcurrency: 3}) {
		t.Fatal("unexpected synthetic owner metadata")
	}
	before := features.state.pool.Stats()
	read := func(selectors ...DiagnosticsSelector) DiagnosticsSummary {
		t.Helper()
		selection, err := NewDiagnosticsContext(selectors...)
		if err != nil {
			t.Fatal(err)
		}
		result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
		if err != nil {
			t.Fatal(err)
		}
		return result.Summary
	}
	poolOnly := read(DiagnosticPostgreSQL)
	if pool, present := poolOnly.PostgreSQL(); !present || pool != wantPool {
		t.Error("PostgreSQL selector did not return the exact retained pool ceiling")
	}
	if worker, present := poolOnly.DeliveryWorkers(); present || worker != (DeliveryWorkerMetadata{}) {
		t.Fatal("PostgreSQL selection included unselected worker metadata")
	}
	workerOnly := read(DiagnosticDeliveryWorkers)
	if worker, present := workerOnly.DeliveryWorkers(); !present || worker != wantWorkers {
		t.Error("worker selector did not return the actual graph-wide sender ceiling")
	}
	if pool, present := workerOnly.PostgreSQL(); present || pool != (PostgreSQLMetadata{}) {
		t.Fatal("worker selection included unselected pool metadata")
	}
	for _, summary := range []DiagnosticsSummary{poolOnly, workerOnly} {
		if _, present := summary.Deployment(); present {
			t.Fatal("unselected deployment diagnostics were included")
		}
		if _, present := summary.Lifecycle(); present {
			t.Fatal("unselected lifecycle diagnostics were included")
		}
		if _, present := summary.Migration(); present {
			t.Fatal("unselected migration diagnostics were included")
		}
	}
	legacy := read(DiagnosticDeployment, DiagnosticMigration, DiagnosticStartupLifecycle)
	if pool, present := legacy.PostgreSQL(); present || pool != (PostgreSQLMetadata{}) {
		t.Fatal("legacy selection included unselected pool metadata")
	}
	if worker, present := legacy.DeliveryWorkers(); present || worker != (DeliveryWorkerMetadata{}) {
		t.Fatal("legacy selection included unselected worker metadata")
	}

	all := []DiagnosticsSelector{DiagnosticDeliveryWorkers, DiagnosticMigration, DiagnosticPostgreSQL, DiagnosticStartupLifecycle, DiagnosticDeployment}
	starting := read(all...)
	pool, poolPresent := starting.PostgreSQL()
	worker, workerPresent := starting.DeliveryWorkers()
	if !poolPresent || pool != wantPool || !workerPresent || worker != wantWorkers {
		t.Fatal("combined selection did not preserve the retained owner metadata")
	}
	if deployment, present := starting.Deployment(); !present || deployment.Profile != PostgresOnly {
		t.Fatal("combined selection lost deployment metadata")
	}
	if migration, present := starting.Migration(); !present || migration.OperationTimeout != time.Second {
		t.Fatal("combined selection lost migration metadata")
	}
	if lifecycle, present := starting.Lifecycle(); !present || lifecycle != DiagnosticsStarting {
		t.Fatal("diagnostics altered the startup observation")
	}
	payload, err := json.Marshal(struct {
		PostgreSQL      PostgreSQLMetadata
		DeliveryWorkers DeliveryWorkerMetadata
	}{pool, worker})
	if err != nil || string(payload) != `{"PostgreSQL":{"PoolOpen":10},"DeliveryWorkers":{"DeliveryEnabled":true,"GraphSenderConcurrency":3}}` {
		t.Fatal("operational diagnostics must be closed, independently serializable projections")
	}
	if strings.Contains(fmt.Sprintf("%#v", starting), privateMarker) {
		t.Fatal("operational summary retained private configuration")
	}
	pool.PoolOpen = 200
	worker.GraphSenderConcurrency = 100
	if retained, _ := starting.PostgreSQL(); retained != wantPool {
		t.Fatal("caller altered detached pool metadata")
	}
	if retained, _ := starting.DeliveryWorkers(); retained != wantWorkers {
		t.Fatal("caller altered detached worker metadata")
	}
	if after := features.state.pool.Stats(); after != before || len(slots) != 1 {
		t.Fatal("diagnostics changed pool activity or acquired a delivery slot")
	}
	if err := stores.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	stopped := read(all...)
	if pool, present := stopped.PostgreSQL(); !present || pool != wantPool {
		t.Fatal("closing a graph changed its detached pool metadata")
	}
	if workers, present := stopped.DeliveryWorkers(); !present || workers != wantWorkers {
		t.Fatal("closing a graph changed its detached worker metadata")
	}
	if lifecycle, present := stopped.Lifecycle(); !present || lifecycle != DiagnosticsStopped {
		t.Fatal("closed graph did not report stopped")
	}
	if lifecycle, present := starting.Lifecycle(); !present || lifecycle != DiagnosticsStarting {
		t.Fatal("closing a graph altered an earlier observation")
	}
	if after := features.state.pool.Stats(); after != before || len(slots) != 1 {
		t.Fatal("closed graph diagnostics changed pool activity or acquired a delivery slot")
	}
}

func TestReferenceOperationalDiagnosticsDistinguishesUnavailableAndDisabled(t *testing.T) {
	selection, err := NewDiagnosticsContext(DiagnosticPostgreSQL, DiagnosticDeliveryWorkers)
	if err != nil {
		t.Fatal(err)
	}
	request := ReferenceDiagnosticsRequest{Context: selection}
	for _, tc := range []struct {
		name          string
		features      *featureState
		workerPresent bool
	}{
		{name: "absent feature graph"},
		{name: "uncomposed worker graph", features: &featureState{}},
		{name: "composed with delivery disabled", features: &featureState{workers: true}, workerPresent: true},
		{name: "delivery missing workers", features: &featureState{workers: true, delivery: &deliverypg.EnqueueService{}, deliverySlots: make(chan struct{}, 3)}},
		{name: "delivery missing sender bound", features: &featureState{workers: true, delivery: &deliverypg.EnqueueService{}, deliveryWorkers: []*deliverypg.Worker{{}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// These deliberately incomplete synthetic states cannot construct a
			// production server. The diagnostic must not invent missing metadata.
			server := &Server{state: &storeState{features: tc.features}}
			result, err := server.ReferenceDiagnostics(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			if pool, present := result.Summary.PostgreSQL(); present || pool != (PostgreSQLMetadata{}) {
				t.Fatal("absent pool was reported as configured")
			}
			if worker, present := result.Summary.DeliveryWorkers(); present != tc.workerPresent || worker != (DeliveryWorkerMetadata{}) {
				t.Fatalf("worker metadata = %+v, present=%t, want present=%t", worker, present, tc.workerPresent)
			}
		})
	}
	var zero DiagnosticsSummary
	if pool, present := zero.PostgreSQL(); present || pool != (PostgreSQLMetadata{}) {
		t.Fatal("zero summary reported pool metadata")
	}
	if worker, present := zero.DeliveryWorkers(); present || worker != (DeliveryWorkerMetadata{}) {
		t.Fatal("zero summary reported worker metadata")
	}
}

func TestReferenceOperationalDiagnosticsSelectionAndCancellation(t *testing.T) {
	for _, selectors := range [][]DiagnosticsSelector{
		{DiagnosticPostgreSQL, DiagnosticPostgreSQL},
		{DiagnosticDeliveryWorkers, DiagnosticDeliveryWorkers},
		{DiagnosticDeliveryWorkers, 255},
		{DiagnosticPostgreSQL, DiagnosticDeployment, DiagnosticMigration, DiagnosticStartupLifecycle, DiagnosticDeliveryWorkers, DiagnosticPostgreSQL},
	} {
		selection, err := NewDiagnosticsContext(selectors...)
		if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || selection != (DiagnosticsContext{}) {
			t.Fatal("invalid operational selection did not deny with an empty context")
		}
	}
	selection, err := NewDiagnosticsContext(DiagnosticPostgreSQL, DiagnosticDeliveryWorkers)
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := NewDiagnosticsContext(DiagnosticDeliveryWorkers, DiagnosticPostgreSQL)
	if err != nil || reversed != selection {
		t.Fatal("operational selector order changed the context")
	}
	config, dependencies, features := serverFixture(t)
	features.state.features.workers = true
	server, err := NewServer(config, dependencies, features)
	if err != nil {
		t.Fatal(err)
	}
	request := ReferenceDiagnosticsRequest{Context: selection}
	result, err := server.ReferenceDiagnostics(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if worker, present := result.Summary.DeliveryWorkers(); !present || worker != (DeliveryWorkerMetadata{}) {
		t.Fatal("selected, composed disabled workers did not report present disabled metadata")
	}
	if pool, present := result.Summary.PostgreSQL(); !present || pool != (PostgreSQLMetadata{PoolOpen: 10}) {
		t.Fatal("disabled delivery suppressed selected pool metadata")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := server.ReferenceDiagnostics(ctx, request); !errors.Is(err, context.Canceled) || result != (ReferenceDiagnosticsResult{}) {
		t.Fatal("cancellation returned a partial operational summary")
	}
	ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if result, err := server.ReferenceDiagnostics(ctx, request); !errors.Is(err, context.DeadlineExceeded) || result != (ReferenceDiagnosticsResult{}) {
		t.Fatal("expired deadline returned a partial operational summary")
	}
}
