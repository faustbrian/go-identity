package reference

import (
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAnonymousDisplaySelectionUsesActualSigninAndSignupSchemas(t *testing.T) {
	if selected, err := anonymousDisplaySelection(StoreConfiguration{}); err != nil || selected != nil {
		t.Fatal("ordinary graph acquired display transfer", err)
	}
	source := identity.AttributeSchema{ID: "guest-public", Version: 1, Fields: []identity.FieldPolicy{{Name: "guest_name", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSystem, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1}}}
	target := source
	target.ID = "permanent-personal"
	target.Fields = append([]identity.FieldPolicy(nil), source.Fields...)
	target.Fields[0].Sensitivity = identity.SensitivityPersonal
	c := StoreConfiguration{Anonymous: &AnonymousConfiguration{Signin: anonymouspg.SigninConfig{FieldSchema: source, DisplayNameField: "guest_name"}, Upgrade: &AnonymousUpgradeConfiguration{DisplayNameTransfer: true}}}
	if selected, err := anonymousDisplaySelection(c); err == nil || selected != nil {
		t.Fatal("selected display transfer invented a target schema")
	}
	c.PasswordSignup = &PasswordSignupConfiguration{}
	c.PasswordSignup.Native.FieldSchema = target
	selected, err := anonymousDisplaySelection(c)
	if err != nil || selected == nil || selected.SourceSchema.ID != source.ID || selected.SourceField != "guest_name" || selected.TargetSchema.ID != target.ID || selected.TargetSchema.Fields[0].Sensitivity != identity.SensitivityPersonal {
		t.Fatal("selected display transfer substituted existing owners", err)
	}
	c.Anonymous.Upgrade.DisplayNameTransfer = false
	if selected, err := anonymousDisplaySelection(c); err != nil || selected != nil {
		t.Fatal("ordinary owner configuration changed", err)
	}
}

func TestAnonymousDisplayHistorySelectionDoesNotEnableTransfer(t *testing.T) {
	c := StoreConfiguration{Anonymous: &AnonymousConfiguration{Upgrade: &AnonymousUpgradeConfiguration{DisplayNameTransfer: true}}}
	if !anonymousDisplayHistorySelected(c.Anonymous.Upgrade) {
		t.Fatal("live transfer omitted required native histories")
	}
	c.Anonymous.Upgrade.DisplayNameTransfer = false
	c.Anonymous.Upgrade.DisplayNameTransferHistory = true
	if !anonymousDisplayHistorySelected(c.Anonymous.Upgrade) {
		t.Fatal("disabled transfer lost installed native histories")
	}
	if live, err := anonymousDisplaySelection(c); err != nil || live != nil {
		t.Fatal("retained history enabled profile transfer", err)
	}
	c.Anonymous.Upgrade.DisplayNameTransferHistory = false
	if anonymousDisplayHistorySelected(c.Anonymous.Upgrade) {
		t.Fatal("fresh default selected optional successor histories")
	}
}

func TestAnonymousDisplayReadinessRequiresExactSuccessorAndOriginalLedger(t *testing.T) {
	history := migrationHistory{namespace: "identity_anonymous_upgrade_collisions", owners: map[migrations.Version]ModuleID{1: "identity/anonymous/postgres"}, guards: []migrationGuard{{version: 1, schema: "anonymous_store", constraints: []string{"upgrades.upgrades_collision_scope_v1", "upgrades.upgrades_collision_count_v1", "upgrades.upgrades_collision_order_v1"}}}}
	original := slices.Clone(history.guards[0].constraints)
	state := &storeState{features: &featureState{anonymous: &anonymousState{displayName: true, displayNameHistory: true, repository: anonymouspg.Config{Schema: "anonymous_store"}}}}
	guards := readinessCatalogGuardsForHistory(state, history, "")
	want := []string{"upgrades.upgrades_display_name_scope_v1", "upgrades.upgrades_collision_count_v1", "upgrades.upgrades_collision_order_v1"}
	if len(guards) != 1 || !slices.Equal(guards[0].constraints, want) {
		t.Fatal("selected readiness still requires removed collision predecessor")
	}
	if !reflect.DeepEqual(history.guards[0].constraints, original) {
		t.Fatal("live readiness projection changed historical collision ownership")
	}
	state.features.anonymous.displayName = false
	if got := readinessCatalogGuardsForHistory(state, history, ""); !slices.Equal(got[0].constraints, want) {
		t.Fatal("runtime opt-out required removed predecessor despite retained history")
	}
	for _, change := range []func(*storeState, *migrationHistory){
		func(s *storeState, _ *migrationHistory) { s.features.anonymous.displayNameHistory = false },
		func(_ *storeState, h *migrationHistory) { h.namespace = "foreign_history" },
		func(_ *storeState, h *migrationHistory) {
			h.owners = map[migrations.Version]ModuleID{1: "identity/session/postgres"}
		},
		func(_ *storeState, h *migrationHistory) {
			h.guards = []migrationGuard{{version: 1, schema: "foreign_store", constraints: original}}
		},
	} {
		copyState := &storeState{features: &featureState{anonymous: &anonymousState{displayNameHistory: true, repository: anonymouspg.Config{Schema: "anonymous_store"}}}}
		copyHistory := history
		change(copyState, &copyHistory)
		if got := readinessCatalogGuardsForHistory(copyState, copyHistory, ""); !slices.Equal(got[0].constraints, original) {
			t.Fatal("foreign or unselected history received selected successor")
		}
	}
	steps, err := (anonymouspg.UpgradeCollisionMigrationSource{Schema: "anonymous_store", Version: 1}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	history.history = steps
	catalog, err := anonymousDisplayMigrations(t.Context(), []migrationHistory{history}, "anonymous_store")
	if err != nil {
		t.Fatal(err)
	}
	for _, selected := range catalog {
		if selected.project(nil)["identity/anonymous/postgres"].Compatibility != MigrationRequired {
			t.Fatal("successor presence replaced mandatory original ledger", selected.namespace)
		}
		step := selected.history[0]
		for _, foreign := range []bool{false, true} {
			name := step.Name()
			if foreign {
				name = "foreign_history"
			}
			record, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), name, step.Checksum(), time.Unix(1700000000, 0), time.Millisecond, false)
			if err != nil {
				t.Fatal(err)
			}
			want := MigrationCompatible
			if foreign {
				want = MigrationIncompatible
			}
			if selected.project([]migrations.Record{record})["identity/anonymous/postgres"].Compatibility != want {
				t.Fatal("selected readiness lost exact history identity", selected.namespace)
			}
		}
	}
}
