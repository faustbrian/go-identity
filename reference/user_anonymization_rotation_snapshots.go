package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationRotationSnapshotMigrationNamespace owns the two concurrent
// indexes, separate from the transactional rotation disposition history.
const UserAnonymizationRotationSnapshotMigrationNamespace = "identity_session_rotation_anonymization"

type rotationSnapshotIndexHistory string

func (s rotationSnapshotIndexHistory) Load(ctx context.Context) ([]migrations.Migration, error) {
	subject, err := (sessionpg.UserAnonymizeRotationSubjectMigrationSource{Schema: string(s), Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	predecessor, err := (sessionpg.UserAnonymizeRotationPredecessorMigrationSource{Schema: string(s), Version: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(subject, predecessor...), nil
}

// UserAnonymizationRotationSnapshotMigrationSource exposes the native subject
// and unique predecessor indexes independently of worker activation. Apply
// the Reference transactional plan first, then use the native PostgreSQL
// runner in the published namespace.
func (s StoreSet) UserAnonymizationRotationSnapshotMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.session == nil || f.session.rotationSnapshotSchema == "" {
		return nil, identity.UnavailableError{}
	}
	return rotationSnapshotIndexHistory(f.session.rotationSnapshotSchema), nil
}

func (s StoreSet) rotationSnapshotAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || f.session.rotationSnapshotSchema == "" {
		return catalog, nil
	}
	const owner ModuleID = "identity/session/postgres"
	schema := f.session.rotationSnapshotSchema
	disposition, err := (sessionpg.UserAnonymizeRotationDispositionMigrationSource{Schema: schema, Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	indexes, err := rotationSnapshotIndexHistory(schema).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_session_rotation_disposition", history: disposition,
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
		guards: []migrationGuard{{version: 2, schema: schema, constraints: []string{"session_rotations.session_rotations_snapshot_disposition"}}},
	}, migrationHistory{
		namespace: UserAnonymizationRotationSnapshotMigrationNamespace, history: indexes,
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{
			{version: 1, schema: schema, tables: []string{"session_rotations_subject_order"}},
			{version: 2, schema: schema, tables: []string{"retired_tokens_rotation_command"}},
		},
	}), nil
}

// UserAnonymizationRotationSnapshotWorker borrows the initialized primary graph
// for bounded disposal of committed rotation snapshots without background work.
type UserAnonymizationRotationSnapshotWorker struct{ service UserAnonymizationService }

// UserAnonymizationRotationSnapshots returns the separately opted-in worker.
func (f FeatureSet) UserAnonymizationRotationSnapshots() (*UserAnonymizationRotationSnapshotWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	n := f.state.features.userAnonymization
	if n == nil || n.rotationSnapshots == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationRotationSnapshotWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep uses the original admitted scope from trusted dispatch. Native storage
// checks current hold and original outcome; this operation preserves retired
// predecessor protection without acknowledging the session consumer.
func (w *UserAnonymizationRotationSnapshotWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (sessionpg.SessionRotationSnapshotSweepResult, error) {
	var zero sessionpg.SessionRotationSnapshotSweepResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if n.rotationSnapshots == nil {
		return zero, identity.UnavailableError{}
	}
	return n.rotationSnapshots.Sweep(ctx, scope, limit)
}
