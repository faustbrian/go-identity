//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresDirectoryUserInventoryPages(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true, directorySyncStandalone: true,
		directoryUserApply: true, directoryUserPreview: true,
	})
}

// Invoke after the existing complete-inventory witness and before any Apply.
// Parent fixture setup must have actually installed the selected native epoch
// history; this helper does not install schema or manufacture a source epoch.
func proveReferenceDirectoryUserInventoryPages(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource,
	request ssopg.DirectoryUserInventoryDriftRequest, apply reference.DirectoryUserApplyConfiguration,
	bindDefault, bindPreview func(context.Context, reference.DirectoryUserApplyConfiguration) *reference.DirectoryUserApplyService,
	assertUnchanged func()) {
	t.Helper()
	defaultOwner := bindDefault(ctx, apply)
	if page, err := defaultOwner.ObserveInventoryDriftPage(ctx, request); !errors.As(err, new(identity.UnavailableError)) || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
		t.Fatal("an ordinary User profile silently selected preview paging", err)
	}
	if owner, err := defaultOwner.RetainInventoryDriftPages(ctx); !errors.As(err, new(identity.UnavailableError)) || owner != nil {
		t.Fatal("an ordinary User profile silently selected retained preview", err)
	}
	legacy, err := defaultOwner.ObserveInventoryDrift(ctx, request)
	if err != nil || !legacy.Complete || len(legacy.Users) != 2 {
		t.Fatal("explicit preview history changed the old complete-inventory profile", err)
	}
	assertUnchanged()
	worker := bindPreview(ctx, apply)
	request.Budget.Resources = 1
	applyOnly := apply
	applyOnly.ApplyAuthorization = referenceDirectoryPolicy{}
	withoutInspection := bindPreview(ctx, applyOnly)
	if page, err := withoutInspection.ObserveInventoryDriftPage(ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
		t.Fatal("Apply or target-known inspection permission disclosed an inventory page", err)
	}
	assertUnchanged()
	first, err := worker.ObserveInventoryDriftPage(ctx, request)
	if err != nil || first.Complete || len(first.Users) != 1 || first.Users[0] != legacy.Users[0] ||
		first.Next == (ssopg.DirectoryUserInventoryDriftPageCursor{}) || first.Epoch.Scope != source.config.Scope ||
		first.Epoch.ConnectionVersion != source.config.ConnectionVersion || first.Epoch.Revision == 0 {
		t.Fatal("explicit Reference preview did not preserve the bounded native User page", err)
	}
	assertUnchanged()
	retention, err := worker.RetainInventoryDriftPages(ctx)
	if err != nil {
		t.Fatal("select preview retention through the initialized native graph", err)
	}
	retained, err := retention.SealCursor(ctx, first.Next)
	if err != nil || len(retained) == 0 {
		t.Fatal("Reference did not explicitly seal its genuine native cursor", err)
	}
	defer clear(retained)
	assertUnchanged()

	// This independently composes and initializes another Reference/native
	// source/executor graph. It receives only retained wire bytes, not runtime
	// cursor custody, source observations or a replacement admission.
	recreated := bindPreview(ctx, apply)
	if page, err := recreated.ContinueInventoryDriftPage(ctx, first.Next, request.Budget); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
		t.Fatal("recreated Reference graph adopted another executor's in-process cursor", err)
	}
	restarted, err := recreated.RetainInventoryDriftPages(ctx)
	if err != nil {
		t.Fatal("select retained preview on independently initialized graph", err)
	}
	overflow := request.Budget
	overflow.Bytes = 1
	if page, err := restarted.Continue(ctx, retained, overflow); err != nil || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
		t.Fatal("retained User overflow disclosed a prefix, epoch or successor", err)
	}
	second, err := restarted.Continue(ctx, retained, request.Budget)
	if err != nil || second.Complete || len(second.Users) != 1 || second.Users[0] != legacy.Users[1] || second.Epoch != first.Epoch ||
		second.Next == (ssopg.DirectoryUserInventoryDriftPageCursor{}) {
		t.Fatal("Reference recreation lost the exact next User, original epoch or attribution", err)
	}
	if retry, err := restarted.Continue(ctx, retained, request.Budget); err != nil || retry.Epoch != second.Epoch || retry.Complete != second.Complete || !slices.Equal(retry.Users, second.Users) {
		t.Fatal("retained preview retry consumed or changed the original successor", err)
	}
	assertUnchanged()
	tailWire, err := restarted.SealCursor(ctx, second.Next)
	if err != nil {
		t.Fatal("recreated Reference graph could not seal its genuine successor", err)
	}
	defer clear(tailWire)
	end, err := restarted.Continue(ctx, tailWire, request.Budget)
	if err != nil || !end.Complete || len(end.Users) != 0 || end.Epoch != first.Epoch || end.Next != (ssopg.DirectoryUserInventoryDriftPageCursor{}) {
		t.Fatal("retained original epoch did not exhaust without another successor", err)
	}
	assertUnchanged()
}

// The existing selected configuration/source is retained exactly; this binder
// changes only explicit User-preview phase and direct-worker authorization.
// It verifies installed owner history through the real read-only migration
// check and never applies a migration, initializes a source or starts ingestion.
func bindReferenceDirectoryUserPreviewGraph(t *testing.T, ctx context.Context, selected reference.StoreConfiguration,
	deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig, apply reference.DirectoryUserApplyConfiguration) *reference.DirectoryUserApplyService {
	t.Helper()
	admin, source := *selected.DirectorySync, *selected.DirectorySync.UserSource
	source.Apply = &apply
	admin.UserSource = &source
	selected.DirectorySync = &admin
	selected.HTTPDirectorySync = nil
	stores, features := composeReferenceDirectoryUserPreviewSelection(t, selected, deps, configs, reference.DirectoryUserPreviewValidate)
	check, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"scim/postgres"}})
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("selected native source epoch history is not actually installed and compatible", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize the selected User-preview graph against actual source history", err)
	}
	worker, err := features.DirectoryUserApply()
	if err != nil {
		t.Fatal("obtain the same joined User executor from the initialized graph", err)
	}
	return worker
}

func composeReferenceDirectoryUserPreviewSelection(t *testing.T, selected reference.StoreConfiguration, deps reference.ReferenceDependencies,
	configs []deliverypg.WorkerConfig, phase reference.DirectoryUserPreviewSchema) (reference.StoreSet, reference.FeatureSet) {
	t.Helper()
	stores, err := reference.ComposeStoresWithDirectoryUserPreview(selected, deps, phase)
	if err != nil {
		t.Fatal("compose the explicit native User-preview phase", err)
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(bounded); err != nil {
			t.Error("close the selected User-preview graph", err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, configs...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	return stores, features
}

// Select and apply the existing native epoch once, before the live User
// journey captures its no-effect baseline. The returned binder only composes
// Validate; individual preview reads and owner recreation never migrate.
func prepareReferenceDirectoryUserPreviewBinding(t *testing.T, ctx context.Context, selected reference.StoreConfiguration,
	deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig) referenceDirectoryUserPreviewBinding {
	t.Helper()
	selected.HTTPDirectorySync = nil
	selected.Migrations = &reference.MigrationApplyPolicy{TenantID: "deployment", ActorID: "operator", LookupKey: [32]byte{8},
		LockTimeout: time.Second, CleanupTimeout: time.Second}
	closeStores := func(stores reference.StoreSet) {
		t.Cleanup(func() {
			bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := stores.Close(bounded); err != nil {
				t.Error("close the User-preview migration fixture graph", err)
			}
		})
	}
	modules := []reference.ModuleID{"scim/postgres"}
	ordinary, err := reference.ComposeStores(selected, deps)
	if err != nil {
		t.Fatal("compose the unchanged default User source predecessor", err)
	}
	closeStores(ordinary)
	defaultPlan, err := ordinary.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if err != nil || len(defaultPlan.Plan.Steps) != 0 {
		t.Fatal("the installed ordinary User source acquired preview history before explicit selection", err)
	}
	_, cold := composeReferenceDirectoryUserPreviewSelection(t, selected, deps, configs, reference.DirectoryUserPreviewValidate)
	if err := cold.Initialize(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("Validate initialized without its exact installed native source epoch", err)
	}
	expand, expansionFeatures := composeReferenceDirectoryUserPreviewSelection(t, selected, deps, configs, reference.DirectoryUserPreviewExpand)
	expansion := applyRequest(t, ctx, expand, modules)
	if len(expansion.Plan.Steps) != 1 {
		t.Fatal("User-preview expansion did not select only its original native epoch step")
	}
	step := expansion.Plan.Steps[0]
	if step.Owner != "scim/postgres" || step.FromVersion != 3 || step.ToVersion != 4 {
		t.Fatal("User-preview expansion changed the existing native SCIM projection prefix")
	}
	expansion.CommandID, expansion.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "directory-user-preview-epoch-expand")
	applied, err := expand.ReferenceMigrationApply(ctx, expansion)
	if err != nil || applied.Result.State() != reference.MigrationApplied || applied.Result.CommandID() != expansion.CommandID || applied.Result.Digest() != expansion.Plan.Digest {
		t.Fatal("apply the genuine selected User-preview epoch plan through Reference", err)
	}
	check, err := expand.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("the applied native epoch history did not become compatible", err)
	}
	if err := expansionFeatures.Initialize(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("Expand enabled serving after applying its migration-only history", err)
	}
	retained, disabled := composeReferenceDirectoryUserPreviewSelection(t, selected, deps, configs, reference.DirectoryUserPreviewValidate)
	if err := disabled.Initialize(ctx); err != nil {
		t.Fatal("disabled Apply failed to retain the validated native epoch history", err)
	}
	if worker, err := disabled.DirectoryUserApply(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("schema retention implicitly selected a User executor", err)
	}
	retainedPlan, err := retained.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if err != nil || len(retainedPlan.Plan.Steps) != 0 {
		t.Fatal("disabled Apply downgraded or replaced the installed epoch history", err)
	}
	measureReferenceDirectorySourceEpochTriggerReadiness(t, ctx, deps, true)
	proveReferenceDirectoryUserPreviewEpochTriggerGuards(t, ctx, selected, deps, configs)
	return func(ctx context.Context, apply reference.DirectoryUserApplyConfiguration) *reference.DirectoryUserApplyService {
		return bindReferenceDirectoryUserPreviewGraph(t, ctx, selected, deps, configs, apply)
	}
}

func proveReferenceDirectoryUserPreviewEpochTriggerGuards(t *testing.T, ctx context.Context, selected reference.StoreConfiguration,
	deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig) {
	t.Helper()
	for _, target := range []struct{ table, trigger string }{
		{"users", "scim_user_directory_source_epoch"},
		{"groups", "scim_group_directory_source_epoch"},
	} {
		for _, mutation := range []string{"disabled", "absent"} {
			t.Run("epoch_trigger_"+target.table+"_"+mutation, func(t *testing.T) {
				pool := deps.PostgreSQL.Raw()
				var originalDefinition, originalEnabled string
				if err := pool.QueryRow(ctx, `SELECT pg_catalog.pg_get_triggerdef(oid),tgenabled::text FROM pg_catalog.pg_trigger
 WHERE tgrelid=pg_catalog.to_regclass($1::text) AND tgname=$2::name`, "scim."+target.table, target.trigger).
					Scan(&originalDefinition, &originalEnabled); err != nil || originalEnabled != "O" && originalEnabled != "A" {
					t.Fatal("read the exact enabled native epoch trigger before the fixture change", err)
				}
				table := pgx.Identifier{"scim", target.table}.Sanitize()
				trigger := pgx.Identifier{target.trigger}.Sanitize()
				alter := "ALTER TABLE " + table + " DISABLE TRIGGER " + trigger
				if mutation == "absent" {
					alter = "DROP TRIGGER " + trigger + " ON " + table
				}
				change, err := pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					_ = change.Rollback(bounded)
				}()
				if _, err := change.Exec(ctx, "SET LOCAL lock_timeout='1s'"); err != nil {
					t.Fatal(err)
				}
				if _, err := change.Exec(ctx, alter); err != nil {
					t.Fatal("change only the selected disposable native epoch trigger", err)
				}
				if err := change.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				defer func() {
					bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					restore, err := pool.Begin(bounded)
					if err != nil {
						t.Error("begin exact native trigger restoration", err)
						return
					}
					defer func() { _ = restore.Rollback(bounded) }()
					if _, err := restore.Exec(bounded, "SET LOCAL lock_timeout='1s'"); err != nil {
						t.Error(err)
						return
					}
					if mutation == "absent" {
						if _, err := restore.Exec(bounded, originalDefinition); err != nil {
							t.Error("restore the exact recorded native trigger definition", err)
							return
						}
					}
					enable := " ENABLE TRIGGER "
					if originalEnabled == "A" {
						enable = " ENABLE ALWAYS TRIGGER "
					}
					if _, err := restore.Exec(bounded, "ALTER TABLE "+table+enable+trigger); err != nil {
						t.Error("restore the exact original native trigger enabled state", err)
						return
					}
					if err := restore.Commit(bounded); err != nil {
						t.Error("commit exact native trigger restoration", err)
						return
					}
					var definition, enabled string
					if err := pool.QueryRow(bounded, `SELECT pg_catalog.pg_get_triggerdef(oid),tgenabled::text FROM pg_catalog.pg_trigger
 WHERE tgrelid=pg_catalog.to_regclass($1::text) AND tgname=$2::name`, "scim."+target.table, target.trigger).
						Scan(&definition, &enabled); err != nil || definition != originalDefinition || enabled != originalEnabled {
						t.Error("native trigger definition or enabled state was not exactly restored", err)
					}
					var ready bool
					if err := pool.QueryRow(bounded, reference.NativeDirectorySourceEpochTriggersQueryForTest).Scan(&ready); err != nil || !ready {
						t.Error("restored native epoch triggers did not satisfy the exact live predicate", err)
					}
				}()
				stores, features := composeReferenceDirectoryUserPreviewSelection(t, selected, deps, configs, reference.DirectoryUserPreviewValidate)
				check, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"scim/postgres"}})
				if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationCompatible {
					t.Fatal("trigger-only change invalidated the otherwise installed native migration ledger", err)
				}
				var originalSchema bool
				if err := pool.QueryRow(ctx, `SELECT pg_catalog.to_regprocedure('scim.advance_directory_source_epoch()') IS NOT NULL
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('scim.connections')
 AND attname='inventory_epoch' AND NOT attisdropped)`).Scan(&originalSchema); err != nil || !originalSchema {
					t.Fatal("trigger-only change removed the installed epoch column or function", err)
				}
				if target.table == "users" && mutation == "disabled" {
					measureReferenceDirectorySourceEpochTriggerReadiness(t, ctx, deps, false)
				}
				if err := features.Initialize(ctx); !errors.As(err, new(identity.UnavailableError)) {
					t.Fatal("Validate served while a native epoch trigger was missing or disabled", err)
				}
			})
		}
	}
}

func measureReferenceDirectorySourceEpochTriggerReadiness(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies, want bool) {
	t.Helper()
	const query = reference.NativeDirectorySourceEpochTriggersQueryForTest
	pool := deps.PostgreSQL.Raw()
	var version string
	var triggers int64
	if err := pool.QueryRow(ctx, `SELECT current_setting('server_version'),(SELECT count(*) FROM pg_catalog.pg_trigger)`).Scan(&version, &triggers); err != nil {
		t.Fatal("read the real disposable catalog context for the native epoch predicate", err)
	}
	var plan json.RawMessage
	if err := pool.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query).Scan(&plan); err != nil {
		t.Fatal("explain the exact zero-binding native epoch trigger query", err)
	}
	var elapsed [3]time.Duration
	for i := range elapsed {
		start := time.Now()
		var ready bool
		if err := pool.QueryRow(ctx, query).Scan(&ready); err != nil || ready != want {
			t.Fatal("the exact native epoch predicate returned the wrong physical readiness", err)
		}
		elapsed[i] = time.Since(start)
	}
	t.Logf("PostgreSQL %s native epoch readiness=%t; catalog triggers=%d; bindings=none; warm client timings=%v; exact plan=%s",
		version, want, triggers, elapsed, plan)
}
