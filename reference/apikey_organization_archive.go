package reference

import (
	"context"
	"sync/atomic"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// retirementForwarder is the organization service's lifecycle observer for a
// selected API-key archive revoker. The organization service is composed
// before API keys, so the revoker is bound afterwards; composition fails if it
// is still unbound at the end of assembly.
type retirementForwarder struct {
	target atomic.Pointer[apikeypg.OrganizationArchiveRevoker]
}

var _ organizationpg.LifecycleObserver = (*retirementForwarder)(nil)

func (f *retirementForwarder) bind(r *apikeypg.OrganizationArchiveRevoker) { f.target.Store(r) }
func (f *retirementForwarder) bound() bool                                 { return f.target.Load() != nil }

func (f *retirementForwarder) OrganizationRetired(ctx context.Context, tenant identity.TenantID, org organization.ID) error {
	r := f.target.Load()
	if r == nil {
		return identity.UnavailableError{}
	}
	return r.OrganizationRetired(ctx, tenant, org)
}

func apiKeyOrganizationArchiveMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	steps, err := (apikeypg.OrganizationArchiveMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_api_key_organization_archive", history: steps, owners: map[migrations.Version]ModuleID{1: "identity/apikey/postgres"}, guards: []migrationGuard{{version: 1, schema: "identity_api_keys", tables: []string{"organization_archive_checkpoints"}}}}), nil
}

// ReconcileAPIKeyOrganizationArchives runs one page of the API-key archive
// recovery sweep: it finishes revocation for up to limit organizations that
// own keys, after the given organization ID. The result carries the next
// cursor (empty when done), the keys revoked and the organizations that
// failed, which never stop the page; retry those on a later sweep. ctx bounds
// the page. Run it after a crash and periodically; the post-archive drive is
// best-effort only.
func (f FeatureSet) ReconcileAPIKeyOrganizationArchives(ctx context.Context, after apikey.OrganizationID, limit int) (apikeypg.OrganizationArchiveSweep, error) {
	w, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return apikeypg.OrganizationArchiveSweep{}, err
	}
	defer done()
	owner := f.state.features.apiKeyStorage()
	if owner == nil || owner.archive == nil {
		return apikeypg.OrganizationArchiveSweep{}, identity.InvalidInputError{Field: "reference_api_key_organization_archive"}
	}
	return owner.archive.ReconcileOrganizationArchives(w, after, limit)
}
