//go:build integration

package reference_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestReferencePostgresSecurityKeyHistoryUpgradeWithOrganizationActions
// installs security keys with the TOTP step-up and no owner actions, then
// adds the TOTP organization owner actions to the same database. Their
// identity_mfa steps overlap identity_mfa_otp's versions; the security-key
// history stays keyed on factor references, so the upgrade plans and
// applies, the installed security-key ledger is unchanged and the upgraded
// graph initializes.
func TestReferencePostgresSecurityKeyHistoryUpgradeWithOrganizationActions(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, securityKeys: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, organization: true,
		securityKeyHistoryUpgrade: true,
	}, true)
}

// referenceSecurityKeyLedger reads the installed security-key factor ledger
// as version, name and checksum triples.
func referenceSecurityKeyLedger(t *testing.T, ctx context.Context, f liveStores) []string {
	t.Helper()
	out := referenceNamespaceLedger(t, ctx, f, reference.SecurityKeyMFAMigrationNamespace)
	if len(out) < 4 {
		t.Fatal("the installed security-key ledger is incomplete", out)
	}
	return out
}

// referenceNamespaceLedger reads one namespace's ledger as version, name and
// checksum triples.
func referenceNamespaceLedger(t *testing.T, ctx context.Context, f liveStores, namespace string) []string {
	t.Helper()
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(namespace)
	if err != nil {
		t.Fatal(err)
	}
	records, err := backend.ReadLedger(ctx)
	if err != nil {
		t.Fatal("a ledger is unreadable", namespace, err)
	}
	out := make([]string, 0, len(records))
	for _, r := range records {
		if r.Dirty() {
			t.Fatal("a ledger is dirty", namespace)
		}
		out = append(out, fmt.Sprintf("%d %s %x", r.Version(), r.Name(), r.Checksum()))
	}
	return out
}

// proveReferenceSecurityKeyHistoryUpgrade adds the TOTP organization owner
// actions to a database the security-key composition installed.
func proveReferenceSecurityKeyHistoryUpgrade(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig) {
	t.Helper()
	before := referenceSecurityKeyLedger(t, ctx, f)
	upgrade := c
	if upgrade.MFAEnrollment == nil || upgrade.MFAEnrollment.ActiveStepUp == nil || upgrade.Organization == nil {
		t.Fatal("the upgrade needs the TOTP step-up and organizations")
	}
	enrollment, stepUp, organization := *upgrade.MFAEnrollment, *upgrade.MFAEnrollment.ActiveStepUp, *upgrade.Organization
	enrollment.ActiveStepUp, upgrade.MFAEnrollment, upgrade.Organization = &stepUp, &enrollment, &organization
	configureReferenceOrganizationMFAOwner(&upgrade)
	stores, err := reference.ComposeStores(upgrade, deps)
	if err != nil {
		t.Fatal("the security-key graph with TOTP owner actions was refused", err)
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(bounded); err != nil {
			t.Error("close the upgraded graph", err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, workerConfigs...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	ownerActions := func() bool {
		for _, step := range referenceNamespaceLedger(t, ctx, f, "identity_mfa") {
			if strings.HasPrefix(step, "17 ") {
				return true
			}
		}
		return false
	}
	if ownerActions() {
		t.Fatal("the security-key database already held the owner-action history")
	}
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/mfa/postgres"})
	request.CommandID = "migration_security_key_owner_actions_01"
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("security-key-owner-actions-upgrade"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the TOTP owner-action history on the security-key database", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("the upgraded security-key graph did not initialize", err)
	}
	if !ownerActions() {
		t.Fatal("the upgrade did not install the owner-action history")
	}
	after := referenceSecurityKeyLedger(t, ctx, f)
	if len(after) != len(before) {
		t.Fatal("the upgrade changed the installed security-key ledger", before, after)
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatal("the upgrade changed the installed security-key ledger", before[i], after[i])
		}
	}
}
