package reference

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestReferenceDiagnosticsSelectsMigrationMetadata(t *testing.T) {
	if _, err := NewDiagnosticsContext(DiagnosticMigration); err != nil {
		t.Fatal("migration diagnostics section was rejected", err)
	}
	for _, selectors := range [][]DiagnosticsSelector{
		{DiagnosticMigration, DiagnosticMigration},
		{DiagnosticMigration, DiagnosticDeployment, DiagnosticMigration},
		{DiagnosticMigration, DiagnosticDeployment, DiagnosticStartupLifecycle, DiagnosticMigration},
		{DiagnosticMigration, 255},
	} {
		selected, err := NewDiagnosticsContext(selectors...)
		if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || selected != (DiagnosticsContext{}) {
			t.Fatal("invalid migration selection returned a context")
		}
	}
}

func TestReferenceDiagnosticsMigrationUsesEffectiveStoreLimits(t *testing.T) {
	const privateMarker = "synthetic-migration-private-marker"
	for _, tc := range []struct {
		name     string
		apply    bool
		lock     time.Duration
		cleanup  time.Duration
		wantLock time.Duration
	}{
		{name: "check-plan only"},
		{name: "default apply lock", apply: true, cleanup: 3 * time.Second, wantLock: 30 * time.Second},
		{name: "lower apply lock", apply: true, lock: time.Second, cleanup: time.Second, wantLock: time.Second},
		{name: "upper apply lock", apply: true, lock: 5 * time.Minute, cleanup: time.Minute, wantLock: 5 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const operationTimeout = 7 * time.Second
			var apply *MigrationApplyPolicy
			if tc.apply {
				apply = &MigrationApplyPolicy{
					TenantID: privateMarker, ActorID: privateMarker, LookupKey: [32]byte{1},
					LockTimeout: tc.lock, CleanupTimeout: tc.cleanup,
				}
			}
			server, stores := migrationDiagnosticsFixture(t, operationTimeout, apply)
			want := MigrationDiagnostics{
				StartupMode: MigrationStartupNoAutomaticApply, OperationTimeout: operationTimeout,
				ExplicitApplySelected: tc.apply, ApplyLockTimeout: tc.wantLock, ApplyCleanupTimeout: tc.cleanup,
			}

			selection, err := NewDiagnosticsContext(DiagnosticMigration)
			if err != nil {
				t.Fatal(err)
			}
			result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
			if err != nil {
				t.Fatal(err)
			}
			metadata, present := result.Summary.Migration()
			if !present || metadata != want {
				t.Fatalf("migration metadata = %+v, present=%t, want %+v", metadata, present, want)
			}
			if _, present := result.Summary.Deployment(); present {
				t.Fatal("unselected deployment section appeared")
			}
			if _, present := result.Summary.Lifecycle(); present {
				t.Fatal("unselected lifecycle section appeared")
			}
			payload, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal("migration metadata is not independently serializable", err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(payload, &fields); err != nil || len(fields) != 5 {
				t.Fatal("migration metadata is not a closed projection")
			}
			for _, field := range []string{"StartupMode", "OperationTimeout", "ExplicitApplySelected", "ApplyLockTimeout", "ApplyCleanupTimeout"} {
				if _, ok := fields[field]; !ok {
					t.Fatal("migration metadata omitted a projected field", field)
				}
			}
			if strings.Contains(string(payload), privateMarker) || strings.Contains(fmt.Sprintf("%#v", result), privateMarker) {
				t.Fatal("migration diagnostics retained private configuration")
			}
			metadata.ApplyLockTimeout = time.Hour
			if next, _ := result.Summary.Migration(); next != want {
				t.Fatal("caller changed detached migration summary")
			}

			all, err := NewDiagnosticsContext(DiagnosticStartupLifecycle, DiagnosticMigration, DiagnosticDeployment)
			if err != nil {
				t.Fatal(err)
			}
			request := ReferenceDiagnosticsRequest{Context: all}
			if err := stores.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			result, err = server.ReferenceDiagnostics(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			if got, present := result.Summary.Migration(); !present || got != want {
				t.Fatal("closed store changed immutable migration metadata")
			}
			if _, present := result.Summary.Deployment(); !present {
				t.Fatal("combined selection omitted deployment metadata")
			}
			if got, present := result.Summary.Lifecycle(); !present || got != DiagnosticsStopped {
				t.Fatal("combined selection did not report stopped lifecycle")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if got, err := server.ReferenceDiagnostics(ctx, request); !errors.Is(err, context.Canceled) || got != (ReferenceDiagnosticsResult{}) {
				t.Fatal("cancelled call returned partial metadata")
			}
		})
	}
}

func TestReferenceDiagnosticsOmitsUnselectedMigrationMetadata(t *testing.T) {
	config, dependencies, features := serverFixture(t)
	server, err := NewServer(config, dependencies, features)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewDiagnosticsContext(DiagnosticStartupLifecycle, DiagnosticDeployment)
	if err != nil {
		t.Fatal(err)
	}
	result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
	if err != nil {
		t.Fatal(err)
	}
	if metadata, present := result.Summary.Migration(); present || metadata != (MigrationDiagnostics{}) {
		t.Fatal("unselected migration metadata appeared")
	}
}

// Compose the actual durable store owner without I/O, then attach the existing
// synthetic server feature fixture; no migration or feature workflow is run.
func migrationDiagnosticsFixture(t *testing.T, operationTimeout time.Duration, apply *MigrationApplyPolicy) (*Server, StoreSet) {
	t.Helper()
	serverConfig, dependencies, fixture := serverFixture(t)
	policy, keys := routerPolicy(t)
	storeConfig := StoreConfiguration{
		DurableAdmission: &DurableAdmissionConfiguration{
			Schema: "risk_store", Namespace: "reference", Policy: policy, Keys: keys,
			ReplayKey: bytes.Repeat([]byte{1}, 32), Tenants: []string{"tenant"},
			MaximumRecords: 1000, Timeout: operationTimeout,
		},
		Migrations: apply,
	}
	stores, err := ComposeStores(storeConfig, dependencies)
	if err != nil {
		t.Fatal("cannot compose migration metadata fixture", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := stores.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	// Inputs are not retained by reference; the store owner's validated copy
	// must remain authoritative before the server is constructed.
	storeConfig.DurableAdmission.Timeout = time.Second
	if apply != nil {
		apply.LockTimeout, apply.CleanupTimeout = 2*time.Second, 2*time.Second
	}
	stores.state.features = fixture.state.features
	serverConfig.Profile = PostgresOnly
	serverConfig.Migration.LockTimeout = 4 * time.Second
	server, err := NewServer(serverConfig, dependencies, FeatureSet{state: stores.state})
	if err != nil {
		t.Fatal("cannot construct server over migration owner", err)
	}
	return server, stores
}
