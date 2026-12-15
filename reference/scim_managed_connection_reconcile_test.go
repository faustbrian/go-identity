package reference

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	migrations "github.com/faustbrian/go-migrations/v3"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestManagedSCIMConnectionReconcileConfigurationRefusesImplicitExport(t *testing.T) {
	c := HTTPManagedSCIMConnectionReconcileConfiguration{
		Native:         ManagedSCIMConnectionConfiguration{CredentialKey: [32]byte{0x5a}},
		TrustedOrigins: []identityhttp.Origin{"https://private.example.test"},
		AdminRate:      &ManagedSCIMCreateAdminConfiguration{Namespace: "private-rate"},
	}
	for _, text := range []string{fmt.Sprint(c), fmt.Sprintf("%#v", c), fmt.Sprintf("%+v", &c)} {
		if !strings.Contains(text, "(redacted)") || strings.Contains(text, "private") {
			t.Fatal("runtime configuration exposed native custody")
		}
	}
	for _, marshal := range []func() ([]byte, error){func() ([]byte, error) { return json.Marshal(c) }, c.MarshalText} {
		wire, err := marshal()
		var invalid identity.InvalidInputError
		if len(wire) != 0 || !errors.As(err, &invalid) || invalid.Field != managedSCIMConnectionReconcileField {
			t.Fatal("runtime configuration permitted implicit export", err)
		}
	}
}

func TestManagedSCIMConnectionReconcileUsesNativeEffectivePageBoundOnly(t *testing.T) {
	for _, configuredMaximum := range []int{50, 128, 500, 1000} {
		native := scim.DefaultLimits()
		native.PageDefault, native.PageMax = configuredMaximum, configuredMaximum
		original := native
		got := managedSCIMConnectionReconcileLimits(native)
		want := original
		want.PageMax = min(configuredMaximum, 128)
		want.PageDefault = want.PageMax
		if got != want || native != original {
			t.Fatal("selected native page bound changed configured custody or unrelated portable limits")
		}
	}
}

func TestManagedSCIMConnectionReconcileSelectsSharedHistoriesAndOneNativeResultSuffix(t *testing.T) {
	ctx := t.Context()
	features := &featureState{httpManagedSCIMCreate: &managedSCIMCreateState{}, httpManagedSCIMUsers: &managedSCIMUsersState{deleteUser: true}}
	stores := StoreSet{state: &storeState{features: features}}
	baseline, err := stores.managedSCIMReadMigrationCatalog(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	features.httpManagedSCIMConnectionReconcile = &managedSCIMConnectionReconcileState{}
	selected, err := stores.managedSCIMReadMigrationCatalog(ctx, nil)
	if err != nil || len(selected) != len(baseline)+1 {
		t.Fatal("reconciliation did not append one independent native result history", err)
	}
	for index, before := range baseline {
		after := selected[index]
		if before.namespace != after.namespace || !slices.EqualFunc(before.history, after.history, func(a, b migrations.Migration) bool { return a.Checksum() == b.Checksum() }) {
			t.Fatal("reconciliation rewrote installed managed, attribution or projection history")
		}
	}
	result := selected[len(selected)-1]
	native, err := (scimpg.ManagedConnectionReconcileResultMigrationSource{Version: 1}).Load(ctx)
	if err != nil || result.namespace != scimConnectionReconcileHistory || len(result.history) != 1 ||
		result.history[0].Checksum() != native[0].Checksum() || result.owners[1] != "scim/postgres" ||
		len(result.guards) != 1 || result.guards[0].version != 1 || result.guards[0].schema != "scim" ||
		!slices.Equal(result.guards[0].tables, []string{"connection_reconcile_results"}) ||
		!slices.Equal(result.guards[0].functions, []string{"keep_connection_reconcile_results"}) {
		t.Fatal("reconciliation did not retain the exact native result migration and ownership guards", err)
	}
	repeated, err := appendManagedSCIMConnectionReconcileHistory(ctx, selected)
	if err != nil || len(repeated) != len(selected) {
		t.Fatal("co-selected reconciliation created another result owner", err)
	}
	features.httpManagedSCIMCreate, features.httpManagedSCIMUsers = nil, nil
	standalone, err := stores.managedSCIMReadMigrationCatalog(ctx, nil)
	if err != nil || len(standalone) != len(selected) {
		t.Fatal("standalone reconciliation omitted native managed or attribution prerequisites", err)
	}
	for index := range selected {
		if selected[index].namespace != standalone[index].namespace || !slices.EqualFunc(selected[index].history, standalone[index].history, func(a, b migrations.Migration) bool { return a.Checksum() == b.Checksum() }) {
			t.Fatal("standalone reconciliation substituted a second common schema owner")
		}
	}
}

func TestManagedSCIMConnectionReconcileCompositionRequiresItsRealGraph(t *testing.T) {
	state := &storeState{}
	if got, err := state.composeManagedSCIMConnectionReconcile(StoreConfiguration{}, ReferenceDependencies{}, nil, nil, nil); err != nil || got != nil {
		t.Fatal("omitted selection must not create owners", err)
	}
	for _, selected := range []HTTPManagedSCIMConnectionReconcileConfiguration{
		{},
		{TrustedOrigins: []identityhttp.Origin{"https://example.test"}},
	} {
		config := StoreConfiguration{HTTPManagedSCIMConnectionReconcile: &selected}
		got, err := state.composeManagedSCIMConnectionReconcile(config, ReferenceDependencies{}, nil, nil, nil)
		var invalid identity.InvalidInputError
		if got != nil || !errors.As(err, &invalid) || invalid.Field != managedSCIMConnectionReconcileField {
			t.Fatal("partial graph selected a reconciliation owner", err)
		}
	}
}
