package reference

import (
	"errors"
	"reflect"
	"testing"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAdminMFARecoveryIssueMigrationSelectionDoesNotInferPredecessors(t *testing.T) {
	catalog := []migrationHistory{{namespace: "unrelated"}}
	unchanged, err := adminMFARecoveryIssueMigrationCatalog(t.Context(), catalog, "risk", false)
	if err != nil || !reflect.DeepEqual(unchanged, catalog) {
		t.Fatal("unselected issuance changed native histories", err)
	}
	var invalid identity.InvalidInputError
	if out, err := adminMFARecoveryIssueMigrationCatalog(t.Context(), catalog, "risk", true); out != nil || !errors.As(err, &invalid) {
		t.Fatal("issue selection invented absent reset predecessors", err)
	}
}

func TestAdminMFARecoveryIssueCapabilityHistoryPreservesNativeLedger(t *testing.T) {
	base, err := migrations.NewFSSource(ownedMigrationFiles{capabilitypg.Migrations()}, ".")
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	old := migrationHistory{namespace: "identity_capability", history: prefix, owners: map[migrations.Version]ModuleID{}}
	for _, step := range prefix {
		old.owners[step.Version()] = "capability/postgres/identity"
	}
	catalog := []migrationHistory{old}
	out, err := adminMFARecoveryIssueCapabilityCatalog(t.Context(), catalog)
	if err != nil || len(out) != 1 || out[0].namespace != old.namespace || !out[0].nativeOnly || !out[0].nativeAfterReference {
		t.Fatal("capability history changed ledgers or allowed transactional application", err)
	}
	native, err := (capabilitypg.AdminMFARecoverySupersessionMigrationSource{}).Load(t.Context())
	if err != nil || !reflect.DeepEqual(out[0].history, native) || !reflect.DeepEqual(catalog[0].history, prefix) {
		t.Fatal("selected capability source changed original bytes or mutated its input", err)
	}
	for _, step := range out[0].history {
		if out[0].executesInReference(step) {
			t.Fatal("native-only capability history entered Reference transaction")
		}
	}
	if len(native) != 11 || native[10].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("fixture did not exercise the published concurrent supersession successor")
	}
	repeated, err := adminMFARecoveryIssueCapabilityCatalog(t.Context(), out)
	if err != nil || !reflect.DeepEqual(repeated, out) {
		t.Fatal("retaining the full native history changed its identity", err)
	}
}

func TestAdminMFARecoveryIssueCapabilityHistoryRejectsConflict(t *testing.T) {
	bad, err := migrations.NewMigration(1, "unrelated", migrations.TransactionModeDefault, "SELECT 1", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, catalog := range [][]migrationHistory{
		{},
		{{namespace: "identity_capability", history: []migrations.Migration{bad}}},
		{{namespace: "identity_capability"}, {namespace: "identity_capability"}},
	} {
		if out, err := adminMFARecoveryIssueCapabilityCatalog(t.Context(), catalog); err == nil || out != nil {
			t.Fatal("missing, foreign or duplicate capability history was adopted")
		}
	}
}

func TestAdminMFARecoveryIssueCapabilitySourceRequiresSelection(t *testing.T) {
	var unavailable identity.UnavailableError
	for _, stores := range []StoreSet{{}, {state: &storeState{features: &featureState{composed: true}}}} {
		if source, err := stores.AdminMFARecoveryIssueCapabilityMigrations(t.Context()); source != nil || !errors.As(err, &unavailable) {
			t.Fatal("unselected graph exposed native issuance migrations", err)
		}
	}
}

func TestAdminMFARecoveryIssueReadinessRequiresEveryActualOwner(t *testing.T) {
	statuses := []ModuleMigrationStatus{}
	for _, owner := range adminMFARecoveryIssueMigrationOwners() {
		statuses = append(statuses, ModuleMigrationStatus{Module: string(owner), Compatibility: MigrationCompatible})
	}
	if !adminMFARecoveryIssueMigrationStatusesReady(statuses) {
		t.Fatal("complete clean owner statuses were rejected")
	}
	for i := range statuses {
		original := statuses[i]
		for _, state := range []MigrationCompatibility{0, MigrationRequired, MigrationIncompatible, MigrationDirty} {
			statuses[i].Compatibility = state
			if adminMFARecoveryIssueMigrationStatusesReady(statuses) {
				t.Fatal("incomplete/dirty native owner became ready")
			}
		}
		statuses[i] = original
	}
	if adminMFARecoveryIssueMigrationStatusesReady(statuses[:len(statuses)-1]) {
		t.Fatal("missing owner became ready")
	}
	statuses[0].Module = statuses[1].Module
	if adminMFARecoveryIssueMigrationStatusesReady(statuses) {
		t.Fatal("duplicate owner substituted for missing owner")
	}
}
