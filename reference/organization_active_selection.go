package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// SetActiveOrganization delegates exactly one session-owned selection change.
// Replaying the original key returns its receipt, not the current selection.
func (f *OrganizationService) SetActiveOrganization(ctx context.Context, r organization.ActiveOrganizationOperationRequest, network string) (organization.StoreResult, error) {
	if f == nil {
		return organization.StoreResult{}, identity.UnavailableError{}
	}
	w, done, n, err := enterOrganization(ctx, f.state, r.Authentication.TenantID, false)
	if err != nil {
		return organization.StoreResult{}, err
	}
	defer done()
	if !n.activeSelection {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	return n.operations.SetActiveOrganization(w, r, network)
}

// GetActiveOrganization observes only the original authenticated session's
// current selection. Native denied or unavailable authority is not absence.
func (f *OrganizationService) GetActiveOrganization(ctx context.Context, r organization.ActiveOrganizationReadRequest) (organization.ActiveOrganizationView, error) {
	if f == nil {
		return organization.ActiveOrganizationView{}, identity.UnavailableError{}
	}
	w, done, n, err := enterOrganization(ctx, f.state, r.Authentication.TenantID, false)
	if err != nil {
		return organization.ActiveOrganizationView{}, err
	}
	defer done()
	if !n.activeSelection {
		return organization.ActiveOrganizationView{}, organization.ErrForbidden
	}
	return n.operations.GetActiveOrganization(w, r)
}

func (s StoreSet) organizationSelectionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || f.session.organizationSelectionSchema == "" {
		return catalog, nil
	}
	schema := f.session.organizationSelectionSchema
	steps, err := (sessionpg.OrganizationSelectionMigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_session_organization_selection", history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"organization_selections"}}}}), nil
}
