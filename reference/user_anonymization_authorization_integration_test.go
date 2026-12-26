//go:build integration

package reference_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

const referenceAuthorizationAnonymizationKeyVersion = 19

func referenceAuthorizationAnonymizationKeys() *reference.UserAnonymizationAuthorizationConfig {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceAuthorizationAnonymizationKeyVersion, [32]byte{0x7a})
	if err != nil {
		panic(err)
	}
	return &reference.UserAnonymizationAuthorizationConfig{
		CurrentKeyVersion: referenceAuthorizationAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceAuthorizationAnonymizationKeyVersion: key},
	}
}

// installReferenceAuthorizationAnonymizationHistory applies the native-only
// authorization anonymization history after Reference's plan, as an operator
// does with the native runner.
func installReferenceAuthorizationAnonymizationHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet) {
	t.Helper()
	source, err := stores.UserAnonymizationAuthorizationMigrationSource()
	if err != nil {
		t.Fatal("read the native authorization anonymization source", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.UserAnonymizationAuthorizationMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the native authorization anonymization history", err)
	}
}

// proveReferenceAuthorizationAnonymization erases the admitted target's role
// assignment, role-set evidence and authority epochs, records both
// authorization acknowledgements and applies them to the identity owner.
func proveReferenceAuthorizationAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	worker, err := features.UserAnonymizationAuthorization()
	if err != nil {
		t.Fatal("user anonymization did not compose its mandatory authorization worker", err)
	}
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	var held bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT legal_hold FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if held {
		setReferenceUserLegalHold(t, ctx, f, scope, false)
	}
	var before int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM authorization_subject_authorities WHERE tenant_id=$1 AND subject_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&before); err != nil || before == 0 {
		t.Fatal("the admitted target had no authority epoch to erase", before, err)
	}
	erased, err := worker.Erase(ctx, scope)
	if err != nil || erased.State != kernel.UserAnonymizeAuthorizationApplied || erased.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("erase the target's authorization state", erased.State, err)
	}
	cached, err := worker.CompleteCache(ctx, scope)
	if err != nil || cached.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("record the cited authorization/valkey not-applicable", cached.State, err)
	}
	var remaining int
	var roles bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM authorization_subject_authorities WHERE tenant_id=$1 AND subject_id=$2),
 pg_catalog.to_regclass('identity.user_role_assignments') IS NOT NULL`, string(scope.TenantID), string(scope.UserID)).Scan(&remaining, &roles); err != nil || remaining != 0 {
		t.Fatal("the target kept authority epochs after erasure", remaining, err)
	}
	if roles {
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.user_role_assignments WHERE tenant_id=$1 AND user_id=$2)+
 (SELECT count(*) FROM identity.user_role_assignment_updates WHERE tenant_id=$1 AND user_id=$2)`, string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil || remaining != 0 {
			t.Fatal("the target kept role assignments after erasure", remaining, err)
		}
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.EvidenceKeyVersion != referenceAuthorizationAnonymizationKeyVersion {
		t.Fatal("apply the authorization acknowledgement", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("read the authorization application", err)
	}
	appliedCache, err := worker.ApplyCacheToOwner(ctx, scope)
	if err != nil {
		t.Fatal("apply the authorization/valkey acknowledgement", err)
	}
	if status, err := worker.CacheApplicationStatus(ctx, scope); err != nil || status != appliedCache {
		t.Fatal("read the authorization/valkey application", err)
	}
}
