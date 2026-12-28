//go:build integration

package reference_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestReferenceSignupOutputAppliesAfterMFAOutputs reproduces the original
// W2-MIGGAP class B refusal: a database that installed the MFA completion
// graph, with its TOTP output dispositions, then selects signup output
// erasure. The signup output step used to replace the whole preparation
// predicate, so Reference refused it (MigrationApplyIncompatible); its
// composing form must now apply.
func TestReferenceSignupOutputAppliesAfterMFAOutputs(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, regeneration: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizeMFAMaterialCleanup: true,
		migrationApplyOrder: true,
	}, true)
}

func proveReferenceSignupOutputAfterMFAOutputs(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig) {
	t.Helper()
	apply := func(name string, selectFeatures func(*reference.UserAnonymizationConfiguration)) {
		t.Helper()
		_, stores, _, _ := composeReferencePasswordPrivacyCutover(t, c, deps, workers, selectFeatures)
		request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/mfa/postgres"})
		request.CommandID = identity.CommandID("migration_order_" + name)
		var err error
		if request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("migration-order-" + name)); err != nil {
			t.Fatal(err)
		}
		result, err := stores.ReferenceMigrationApply(ctx, request)
		if err != nil || result.Result.State() != reference.MigrationApplied {
			t.Fatal("apply the "+name+" graph", result.Result.State(), err)
		}
	}
	mfa := func(n *reference.UserAnonymizationConfiguration) { selectReferenceMFACompletion(t, n) }
	apply("mfa_outputs", mfa)
	apply("signup_output", func(n *reference.UserAnonymizationConfiguration) {
		mfa(n)
		n.EnableSignupOutputErasure = true
	})
	// W2-MIGGAP class A: signup input after MFA request input used to fail on
	// the shared history's fixed signup input version (5203 below an applied
	// 5210). It now installs at 5213, and its composing step keeps the MFA
	// route exclusion.
	apply("signup_input", func(n *reference.UserAnonymizationConfiguration) {
		mfa(n)
		n.EnableSignupOutputErasure = true
		n.EnableSignupInputErasure = true
	})
	var mfaExcluded, signupExcluded bool
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT strpos(d,$1)>0, strpos(d,$2)>0
 FROM (SELECT pg_catalog.pg_get_triggerdef(oid) d FROM pg_catalog.pg_trigger
 WHERE tgrelid='identity.request_key_mappings'::regclass AND tgname='request_key_mapping_preparation_guard') x`,
		"'identity.mfa.otp-send'", "'identity.password.signup'").Scan(&mfaExcluded, &signupExcluded); err != nil || !mfaExcluded || !signupExcluded {
		t.Fatal("signup input after MFA input lost a route exclusion", mfaExcluded, signupExcluded, err)
	}
}

// TestReferenceOriginalSignupInputLostExclusionsAreRefused covers a database
// whose shared history recorded the original signup input step after another
// input disposition was installed: that step replaced the whole shared
// predicate and dropped the other disposition's route exclusion. Reference
// adopts the ledger through the original-step variant, but must refuse to
// serve it, naming the lost route, instead of silently running without it.
func TestReferenceOriginalSignupInputLostExclusionsAreRefused(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, regeneration: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizeMFAMaterialCleanup: true,
		migrationLostExclusions: true,
	}, true)
}

func proveReferenceOriginalSignupInputLostExclusionsRefused(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig) {
	t.Helper()
	compose := func(name string, selectFeatures func(*reference.UserAnonymizationConfiguration)) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		_, stores, features, _ := composeReferencePasswordPrivacyCutover(t, c, deps, workers, selectFeatures)
		request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres"})
		request.CommandID = identity.CommandID("migration_lost_" + name)
		var err error
		if request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("migration-lost-" + name)); err != nil {
			t.Fatal(err)
		}
		result, err := stores.ReferenceMigrationApply(ctx, request)
		if err != nil || result.Result.State() != reference.MigrationApplied {
			t.Fatal("apply the "+name+" graph", result.Result.State(), err)
		}
		return stores, features
	}
	changeStores, _ := compose("change_input", func(n *reference.UserAnonymizationConfiguration) { n.EnablePasswordChangeInputSweep = true })

	db := stdlib.OpenDBFromPool(deps.PostgreSQL.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runNative := func(namespace string, source migrations.Source) {
		t.Helper()
		ledger, err := backend.ForNamespace(namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(source, ledger)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("native install in "+namespace, err)
		}
	}
	// The password change sweep's native-only origin index.
	index, err := changeStores.UserAnonymizationPasswordChangeInputMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	runNative(reference.UserAnonymizationPasswordChangeInputIndexNamespace, index)
	// Another input disposition appends its route exclusion first.
	runNative("identity_test_password_first_set_input", kernel.UserAnonymizePasswordFirstSetInputMigrationSource{Version: 1})
	// An older runner then installed the original signup input step in the
	// shared history, replacing the whole predicate.
	base := kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 1017}, Version: 1018,
	}
	change, err := (kernel.UserAnonymizePasswordChangeInputMigrationSource{
		Base: kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: 5200, ValidationVersion: 5201}, Version: 5202,
	}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := kernel.UserAnonymizeSignupInputLegacyStep(ctx, 5203)
	if err != nil {
		t.Fatal(err)
	}
	runNative("identity_request_preparation_disposition", migrationCheckPrefix(append(slices.Clone(change[len(change)-3:]), legacy)))

	_, features := compose("signup_input", func(n *reference.UserAnonymizationConfiguration) {
		n.EnablePasswordChangeInputSweep = true
		n.EnableSignupInputErasure = true
	})
	err = features.Initialize(ctx)
	var lost kernel.RequestPreparationExclusionError
	if !errors.As(err, &lost) || !slices.Equal(lost.Missing, []string{"identity.password.set"}) {
		t.Fatal("Reference served an adopted database whose original signup input step dropped an exclusion", err)
	}
}
