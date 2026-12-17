package reference

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestManagedSCIMWithdrawalMigrationSelectionRetainsNativeHistoryAndReadiness(t *testing.T) {
	ctx := t.Context()
	features := &featureState{}
	stores := StoreSet{state: &storeState{features: features}}
	omitted, err := stores.managedSCIMReadMigrationCatalog(ctx, nil)
	if err != nil || len(omitted) != 0 {
		t.Fatal("omitted managed selection admitted native history", err)
	}
	features.httpManagedSCIMConnectionReconcile = &managedSCIMConnectionReconcileState{}
	dryRun, err := stores.managedSCIMReadMigrationCatalog(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	features.httpManagedSCIMConnectionReconcile = &managedSCIMConnectionReconcileState{membershipWithdrawal: false}
	explicitDefault, err := stores.managedSCIMReadMigrationCatalog(ctx, nil)
	if err != nil || !reflect.DeepEqual(explicitDefault, dryRun) {
		t.Fatal("explicit default changed the existing DryRun catalogue", err)
	}
	suffixes := []struct {
		namespace string
		source    migrations.Source
	}{
		{"identity_organization_directory_successor", organizationpg.DirectoryMembershipSuccessorMigrationSource{Version: 1}},
		{"identity_organization_directory_role_successor", organizationpg.DirectoryTeamRoleSuccessorMigrationSource{Version: 1}},
		{"identity_org_managed_scim_bulk_successor", organizationpg.ManagedSCIMMembershipSuccessorMigrationSource{Version: 1}},
		{"identity_org_managed_scim_replace_successor", organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 1}},
		{"identity_org_managed_scim_patch_successor", organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 1}},
		{"identity_org_managed_scim_reconcile_withdrawal", organizationpg.ManagedSCIMReconcileWithdrawalEffectMigrationSource{Version: 1}},
	}
	for _, suffix := range suffixes {
		if slices.ContainsFunc(dryRun, func(h migrationHistory) bool { return h.namespace == suffix.namespace }) {
			t.Fatal("default DryRun selected a withdrawal successor history", suffix.namespace)
		}
	}
	result := withdrawalMigrationTestHistory(t, dryRun, scimConnectionReconcileHistory)
	nativeResult, err := (scimpg.ManagedConnectionReconcileResultMigrationSource{Version: 1}).Load(ctx)
	if err != nil || !reflect.DeepEqual(result.history, nativeResult) {
		t.Fatal("default changed the native DryRun result source", err)
	}
	features.httpManagedSCIMConnectionReconcile.membershipWithdrawal = true
	standalone, err := stores.managedSCIMReadMigrationCatalog(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("fresh standalone preserves native predecessor order and metadata", func(t *testing.T) {
		if len(standalone) != len(dryRun)+len(suffixes) || !reflect.DeepEqual(standalone[:len(dryRun)], dryRun) {
			t.Fatal("selected standalone profile changed the DryRun prefix or added unrelated history")
		}
		for i, suffix := range suffixes {
			h := standalone[len(dryRun)+i]
			native, err := suffix.source.Load(ctx)
			if err != nil || h.namespace != suffix.namespace || !reflect.DeepEqual(h.history, native) {
				t.Fatal("selection changed supplier SQL, names, versions, checksums, modes or predecessor order", suffix.namespace, err)
			}
			for _, step := range native {
				if h.owners[step.Version()] != "organization/postgres" || !h.executesInReference(step) {
					t.Fatal("native effect predecessor changed owner or Reference execution eligibility", suffix.namespace)
				}
			}
		}
		effect := withdrawalMigrationTestHistory(t, standalone, "identity_org_managed_scim_reconcile_withdrawal")
		if len(effect.guards) != 1 || effect.guards[0].schema != "organization" || effect.guards[0].version != 1 ||
			!slices.Equal(effect.guards[0].constraints, []string{"command_effects.organization_directory_successor_scope"}) ||
			effect.guards[0].constraintValue != "identity.scim.connection-reconcile.withdraw-membership" {
			t.Fatal("selected native effect lost its real readiness constraint/value guard")
		}
		repeated, err := appendManagedSCIMReconcileWithdrawalHistory(ctx, slices.Clone(standalone))
		if err != nil || !reflect.DeepEqual(repeated, standalone) {
			t.Fatal("repeated selection duplicated or rewrote native histories", err)
		}
	})

	t.Run("already selected native Bulk prefixes are retained once", func(t *testing.T) {
		shared, err := (kernel.RequestKeyPreparationMigrationSource{
			Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 1017}, Version: 1018,
		}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, users := range []scimpg.ManagedBulkUserMutations{{}, {Replace: true}, {Replace: true, Patch: true}} {
			bulkFeatures := &featureState{
				httpManagedSCIMConnectionReconcile: &managedSCIMConnectionReconcileState{membershipWithdrawal: true},
				httpManagedSCIMUsers:               &managedSCIMUsersState{bulk: &managedSCIMBulkSelection{policy: scimpg.ManagedBulkPolicy{UserDelete: true}, users: users}},
			}
			bulkStores := StoreSet{state: &storeState{features: bulkFeatures}}
			prior, err := bulkStores.scimBulkMigrationCatalog(ctx, []migrationHistory{{history: shared}})
			if err != nil {
				t.Fatal("construct actual selected Bulk migration catalogue", err)
			}
			selected, err := bulkStores.managedSCIMReadMigrationCatalog(ctx, slices.Clone(prior))
			if err != nil || len(selected) < len(prior) || !reflect.DeepEqual(selected[:len(prior)], prior) {
				t.Fatal("Apply rewrote a previously selected native Bulk history", err)
			}
			seen := make(map[string]bool)
			for _, h := range selected {
				if seen[h.namespace] {
					t.Fatal("co-selection duplicated a physical history", h.namespace)
				}
				seen[h.namespace] = true
			}
			previous := -1
			for _, suffix := range suffixes {
				index := slices.IndexFunc(selected, func(h migrationHistory) bool { return h.namespace == suffix.namespace })
				native, err := suffix.source.Load(ctx)
				if err != nil || index <= previous || !reflect.DeepEqual(selected[index].history, native) {
					t.Fatal("co-selected prefix is missing, reordered or replaced", suffix.namespace, err)
				}
				previous = index
			}
		}
	})

	t.Run("missing predecessor stays required in the normal plan", func(t *testing.T) {
		snapshots := make([]migrationSnapshot, 0, len(suffixes))
		for _, suffix := range suffixes {
			h := withdrawalMigrationTestHistory(t, standalone, suffix.namespace)
			statuses := h.project(nil)
			if statuses["organization/postgres"].Compatibility != MigrationRequired {
				t.Fatal("uninstalled native predecessor was treated as ready", suffix.namespace)
			}
			snapshots = append(snapshots, migrationSnapshot{history: h, statuses: statuses})
		}
		plan, err := buildMigrationPlan(snapshots, []ModuleID{"organization/postgres"})
		if err != nil || len(plan.Steps) != len(suffixes) || plan.Digest == ([32]byte{}) {
			t.Fatal("normal readiness did not plan the complete native predecessor chain", err)
		}
		for i, snapshot := range snapshots {
			if plan.Steps[i].Owner != "organization/postgres" || plan.Steps[i].SourceDigest != migrationSourceDigest(snapshot.history) {
				t.Fatal("normal plan substituted or reordered a required native predecessor", i)
			}
		}
	})

	t.Run("contradictory predecessor ledger cannot produce executable work", func(t *testing.T) {
		h := withdrawalMigrationTestHistory(t, standalone, "identity_org_managed_scim_patch_successor")
		step := h.history[0]
		for _, dirty := range []bool{false, true} {
			checksum := step.Checksum()
			compatibility := MigrationDirty
			if !dirty {
				// Use another authentic supplier identity, not invented DDL or a
				// simulated domain outcome, to represent contradictory metadata.
				other := withdrawalMigrationTestHistory(t, standalone, "identity_org_managed_scim_replace_successor")
				checksum = other.history[0].Checksum()
				compatibility = MigrationIncompatible
			}
			record, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), checksum, time.Unix(100, 0).UTC(), time.Second, dirty)
			if err != nil {
				t.Fatal(err)
			}
			records := []migrations.Record{record}
			statuses := h.project(records)
			if statuses["organization/postgres"].Compatibility != compatibility {
				t.Fatal("normal readiness accepted unresolved or changed predecessor metadata", dirty)
			}
			plan, err := buildMigrationPlan([]migrationSnapshot{{history: h, records: records, statuses: statuses}}, []ModuleID{"organization/postgres"})
			var conflict identity.ConflictError
			if !errors.As(err, &conflict) || plan.Digest != ([32]byte{}) || len(plan.Steps) != 0 {
				t.Fatal("contradictory predecessor yielded executable migration work", dirty, err)
			}
		}
	})
}

func withdrawalMigrationTestHistory(t *testing.T, catalog []migrationHistory, namespace string) migrationHistory {
	t.Helper()
	index := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == namespace })
	if index < 0 {
		t.Fatalf("missing actual selected native history %s", namespace)
	}
	return catalog[index]
}
