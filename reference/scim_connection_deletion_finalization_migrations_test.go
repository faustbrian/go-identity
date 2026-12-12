package reference

import (
	"context"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

const SCIMDeletionStorageQueryForTest = scimDeletionStorageQuery

func TestSCIMConnectionDeletionPhaseDoesNotEnableEarlierOperator(t *testing.T) {
	c := StoreConfiguration{Organization: new(OrganizationConfiguration), Session: new(SessionConfiguration), OTP: new(OTPSendConfiguration)}
	for _, phase := range []SCIMDeletionHistoryPhase{0, SCIMDeletionHistoryPrepare, SCIMDeletionHistoryCutover, SCIMDeletionHistoryTerminal} {
		c.SCIMDeletionHistory = phase
		if err := validateSCIMDeletionSelection(c); err != nil {
			t.Fatalf("phase %d rejected with the finalizer disabled: %v", phase, err)
		}
		state := &storeState{features: &featureState{composed: true, scimDeletionHistory: phase}}
		if owner, err := (FeatureSet{state: state}).SCIMConnectionDeletionFinalization(); owner != nil || err != (identity.UnavailableError{}) {
			t.Fatalf("phase %d selected an implicit finalizer: %v", phase, err)
		}
	}
	c.SCIMConnectionDeletionFinalization = &SCIMConnectionDeletionFinalizationConfiguration{
		Native:              ManagedSCIMConnectionConfiguration{Authorization: &serverNoCallPolicy{marker: 1}},
		Privacy:             &serverNoCallPolicy{marker: 2},
		MaterialDisposition: &serverNoCallPolicy{marker: 3},
	}
	c.SCIMDeletionHistory = SCIMDeletionHistoryTerminal
	if err := validateSCIMDeletionSelection(c); err != nil {
		t.Fatal("terminal phase rejected explicit authority selection", err)
	}
	for _, phase := range []SCIMDeletionHistoryPhase{0, SCIMDeletionHistoryPrepare, SCIMDeletionHistoryCutover, SCIMDeletionHistoryTerminal + 1} {
		c.SCIMDeletionHistory = phase
		if err := validateSCIMDeletionSelection(c); err == nil {
			t.Fatalf("phase %d accepted an early or unknown finalizer selection", phase)
		}
	}
}

func TestSCIMConnectionDeletionFinalizationRetainsNativePhaseModesAndInstalledPrefix(t *testing.T) {
	ctx := t.Context()
	catalog := scimDeletionPreparationTestCatalog(t, ctx)
	original := slices.Clone(catalog)
	selected, err := appendSCIMConnectionDeletionPreparationHistories(ctx, catalog)
	if err != nil {
		t.Fatal(err)
	}
	for i, predecessor := range original {
		if selected[i].namespace != predecessor.namespace || !slices.Equal(selected[i].history, predecessor.history) {
			t.Fatal("preparation changed an installed native prefix")
		}
	}
	for _, namespace := range []string{SCIMStandalonePreparationCutoverMigrationNamespace,
		SCIMConnectionDeletionSCIMAcknowledgementNamespace, SCIMConnectionDeletionSettlementMigrationNamespace} {
		if slices.ContainsFunc(selected, func(history migrationHistory) bool { return history.namespace == namespace }) {
			t.Fatal("preparation installation selected the later writer cutover or terminal boundary")
		}
	}
	if history, err := appendSCIMConnectionDeletionTerminalHistories(ctx, selected); err == nil || history != nil {
		t.Fatal("terminal history was admitted without the separately selected writer cutover")
	}
	namespaces := make(map[string]bool, len(selected))
	for _, history := range selected {
		if namespaces[history.namespace] {
			t.Fatal("preparation selected the same permanent native ledger twice")
		}
		namespaces[history.namespace] = true
	}
	preparation := scimDeletionTestHistory(t, selected, SCIMConnectionDeletionPreparationMigrationNamespace)
	standalone := scimDeletionTestHistory(t, selected, SCIMStandalonePreparationMigrationNamespace)
	for _, history := range []migrationHistory{preparation, standalone} {
		if !history.nativeOnly || !history.nativeAfterReference {
			t.Fatal("mixed native history could be partially executed by the transactional Reference runner")
		}
		for _, step := range history.history {
			if history.executesInReference(step) {
				t.Fatal("transactional runner selected a phase from a native-only history")
			}
		}
	}
	if preparation.history[2].TransactionMode() != migrations.TransactionModeNone ||
		standalone.history[2].TransactionMode() != migrations.TransactionModeNone ||
		standalone.history[5].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("native Bulk inventory, provenance or legacy-presence index lost its nontransactional phase")
	}
	selected, err = appendSCIMStandalonePreparationCutoverHistory(ctx, selected)
	if err != nil {
		t.Fatal(err)
	}
	selected, err = appendSCIMConnectionDeletionTerminalHistories(ctx, selected)
	if err != nil {
		t.Fatal(err)
	}
	terminal := scimDeletionTestHistory(t, selected, SCIMConnectionDeletionSettlementMigrationNamespace)
	want, err := (scimpg.ConnectionDeletionSettlementMigrationSource{Version: 1, CommandIndexVersion: 2, EventIndexVersion: 3, ValidationVersion: 4}).Load(ctx)
	if err != nil || !slices.Equal(terminal.history, want) {
		t.Fatal("terminal selection changed native SQL, names, versions, checksums or transaction modes", err)
	}
}

func TestSCIMConnectionDeletionPreparationReusesSharedDispositionSuffix(t *testing.T) {
	ctx := t.Context()
	catalog := scimDeletionPreparationTestCatalog(t, ctx)
	catalog, _, err := ensureSCIMSharedPreparationDispositionHistory(ctx, catalog)
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(catalog, func(history migrationHistory) bool {
		return history.namespace == scimSharedPreparationDispositionHistory
	})
	shared := catalog[index]
	base := kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 1017}, Version: 1018,
	}
	disposition := kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: 5200, ValidationVersion: 5201}
	full, err := (kernel.UserAnonymizePasswordChangeInputMigrationSource{Base: disposition, Version: 5202}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	shared.history = slices.Clone(full[len(full)-3:])
	shared.owners = map[migrations.Version]ModuleID{5200: "identity/postgres", 5201: "identity/postgres", 5202: "identity/postgres"}
	catalog[index] = shared
	selected, err := appendSCIMConnectionDeletionPreparationHistories(ctx, catalog)
	if err != nil {
		t.Fatal(err)
	}
	got := scimDeletionTestHistory(t, selected, scimSharedPreparationDispositionHistory)
	if !slices.Equal(got.history, shared.history) || got.owners[5202] != "identity/postgres" {
		t.Fatal("SCIM selection shortened or reassigned installed password-change input history")
	}
	repeated, err := appendSCIMConnectionDeletionPreparationHistories(ctx, selected)
	if err != nil || len(repeated) != len(selected) {
		t.Fatal("repeat selection duplicated a native ledger or rejected unchanged native history", err)
	}
}

func scimDeletionPreparationTestCatalog(t *testing.T, ctx context.Context) []migrationHistory {
	t.Helper()
	catalog, err := ensureSCIMProjectionHistory(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	projection := fixedMigrationSource(catalog[0].history)
	managed, err := (scimpg.ManagedConnectionsMigrationSource{Base: projection, Version: scimManagedVersion}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	catalog = append(catalog, migrationHistory{namespace: scimManagedHistory, history: managed[len(catalog[0].history):],
		owners: map[migrations.Version]ModuleID{scimManagedVersion: "scim/postgres"}})
	admission := scimpg.BulkAdmissionMigrationSource{Base: projection, Version: 4}
	children := scimpg.BulkChildExecutionMigrationSource{Base: admission, Version: 5}
	mutations := scimpg.BulkGroupMutationMigrationSource{Base: children, Version: 6}
	typed := scimpg.BulkTypedValidationMigrationSource{Base: mutations, Version: 7, ValidationVersion: 8}
	bulk, err := (scimpg.BulkSnapshotValidationMigrationSource{Base: typed, Version: 9, ValidationVersion: 10}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	catalog = append(catalog, migrationHistory{namespace: scimBulkHistory, history: bulk[len(catalog[0].history):]})
	catalog, err = appendManagedSCIMConnectionDeletionHistory(ctx, catalog)
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func scimDeletionTestHistory(t *testing.T, catalog []migrationHistory, namespace string) migrationHistory {
	t.Helper()
	for _, history := range catalog {
		if history.namespace == namespace {
			return history
		}
	}
	t.Fatalf("missing selected history %s", namespace)
	return migrationHistory{}
}
