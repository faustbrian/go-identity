//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	auditpg "github.com/faustbrian/go-audit/postgres"
	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const referenceCatalogOperator = "reference-catalog-operator"

// referenceCatalogSetupPolicy lets only the deploy operator read its own
// catalog initialization and built-in upgrade receipts.
type referenceCatalogSetupPolicy struct{}

func (referenceCatalogSetupPolicy) Decide(ctx context.Context, d authzv3.DecisionContext) (authzv3.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authzv3.Decision{}, err
	}
	r := d.Request
	if r.Subject.Kind == authzv3.SubjectServiceAccount && r.Subject.ID == referenceCatalogOperator && (r.Action == "identity.platform.catalog.initialize" || r.Action == "identity.platform.catalog.upgrade-builtins" || r.Action == "identity.platform.bootstrap-administrator") && r.Resource.Type == "identity.platform" {
		return authzv3.Decision{Outcome: authzv3.Allow, Revision: d.PolicyRevision}, nil
	}
	return authzv3.Decision{Outcome: authzv3.Deny, Revision: d.PolicyRevision}, nil
}

// initializeReferencePlatformCatalog runs the supported deploy-time catalog
// initialization, the way deploy tooling does, outside the serving graph.
func initializeReferencePlatformCatalog(t *testing.T, ctx context.Context, f liveStores, config reference.StoreConfiguration, administrator identity.UserID) {
	t.Helper()
	a := config.AdminAuthorization
	catalog, err := kernel.NewPlatformCatalog(f.pool, kernel.PlatformCatalogConfig{GlobalAuthorityID: a.GlobalAuthorityID, MaximumDuration: a.CatalogDuration})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: a.Coordinator.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	receipts := kernel.CommandQueryPolicy{Authorization: referenceCatalogSetupPolicy{}, Clock: clock.System{}, PolicyVersion: 9}
	coordinator := a.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &receipts, &receipts
	setup, err := kernel.NewPlatformCatalogSetup(f.pool, domain, kernel.PlatformCatalogSetupConfig{
		Coordinator: coordinator, Audit: audits, Lifecycle: outbox, Catalog: catalog, ControlPlaneTenantID: otpTenant,
		PolicyID: "reference-catalog-setup", AuditRetentionVersion: 1, KeyAuthority: [32]byte{233}, Clock: clock.System{},
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := authorization.NewIdempotencyKey([]byte("reference-catalog-setup"))
	if err != nil {
		t.Fatal(err)
	}
	request := kernel.PlatformCatalogInitializeRequest{IdempotencyKey: key, Operator: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: referenceCatalogOperator}, Administrator: administrator}
	snapshot, err := setup.InitializeCatalog(ctx, request)
	if err != nil && !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("platform catalog initialization", err)
	}
	if err == nil && snapshot.PolicyVersion != 1 {
		t.Fatal("platform catalog not initialized at revision 1", snapshot.PolicyVersion)
	}
	if replay, err := setup.InitializeCatalog(ctx, request); err != nil || replay.PolicyVersion != 1 {
		t.Fatal("same-key initialization did not replay the original snapshot", replay.PolicyVersion, err)
	}
	// Deploy tooling runs the built-in upgrade on every release; on a catalog
	// this release seeded it changes nothing.
	current, err := catalog.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	upgraded, err := setup.UpgradeBuiltins(ctx, kernel.PlatformCatalogUpgradeRequest{Operator: request.Operator, Administrator: administrator})
	if err != nil || len(upgraded.Added) != 0 || len(upgraded.Replaced) != 0 || upgraded.Snapshot != current {
		t.Fatal("built-in upgrade of a current catalog changed it", upgraded, err)
	}
}
