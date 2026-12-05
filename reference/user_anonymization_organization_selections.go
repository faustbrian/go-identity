package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationOrganizationSelectionMigrationNamespace owns the concurrent
// subject index, separate from the transactional organization disposition.
const UserAnonymizationOrganizationSelectionMigrationNamespace = "identity_session_org_selection_anonymization"

// UserAnonymizationOrganizationSelectionMigrationSource exposes the native
// subject index when its history is retained, independently of worker use.
// Apply the Reference transactional plan first, then use the native PostgreSQL
// runner in the published namespace.
func (s StoreSet) UserAnonymizationOrganizationSelectionMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.session == nil || !f.session.organizationSelectionAnonymization || f.session.organizationSelectionSchema == "" {
		return nil, identity.UnavailableError{}
	}
	return organizationSelectionSnapshotIndexSource(f.session.organizationSelectionSchema), nil
}

func organizationSelectionSnapshotIndexSource(schema string) migrations.Source {
	return sessionpg.UserAnonymizeOrganizationSelectionSubjectMigrationSource{Schema: schema, Version: 1}
}

func (s StoreSet) organizationSelectionAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || !f.session.organizationSelectionAnonymization {
		return catalog, nil
	}
	const owner ModuleID = "identity/session/postgres"
	schema := f.session.organizationSelectionSchema
	disposition, err := (sessionpg.UserAnonymizeOrganizationSelectionDispositionMigrationSource{Schema: schema, Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	indexes, err := organizationSelectionSnapshotIndexSource(schema).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_session_org_selection_disposition", history: disposition,
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
		guards: []migrationGuard{{version: 2, schema: schema, constraints: []string{"organization_selections.organization_selections_snapshot_disposition"}}},
	}, migrationHistory{
		namespace: UserAnonymizationOrganizationSelectionMigrationNamespace, history: indexes,
		owners: map[migrations.Version]ModuleID{1: owner}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"organization_selections_subject_order"}}},
	}), nil
}

// UserAnonymizationOrganizationSelectionWorker borrows the initialized primary
// graph to dispose committed selection snapshots. It starts no background work.
type UserAnonymizationOrganizationSelectionWorker struct{ service UserAnonymizationService }

// UserAnonymizationOrganizationSelections returns the separately opted-in worker.
func (f FeatureSet) UserAnonymizationOrganizationSelections() (*UserAnonymizationOrganizationSelectionWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	n := f.state.features.userAnonymization
	if n == nil || n.organizationSelections == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationOrganizationSelectionWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep uses the scope of the exact admitted cascade. Native storage checks
// current hold and original outcome; this operation does not acknowledge the
// session consumer or change account status.
func (w *UserAnonymizationOrganizationSelectionWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (sessionpg.OrganizationSelectionSnapshotSweepResult, error) {
	var zero sessionpg.OrganizationSelectionSnapshotSweepResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if n.organizationSelections == nil {
		return zero, identity.UnavailableError{}
	}
	return n.organizationSelections.Sweep(ctx, scope, limit)
}
