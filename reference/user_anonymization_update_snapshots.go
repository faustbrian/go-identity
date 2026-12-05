package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationUpdateSnapshotMigrationNamespace owns the concurrent
// session-update subject index, separate from transactional device history.
const UserAnonymizationUpdateSnapshotMigrationNamespace = "identity_session_update_snapshot_anonymization"

const userAnonymizationUpdateSnapshotMigrationVersion = 1

func userAnonymizationUpdateSnapshotMigrationSource(schema string) migrations.Source {
	return sessionpg.UserAnonymizeUpdateSubjectMigrationSource{Schema: schema, Version: userAnonymizationUpdateSnapshotMigrationVersion}
}

// UserAnonymizationUpdateSnapshotMigrationSource returns selected native index
// history independently of the worker. Apply the Reference transactional plan
// first, then use the native PostgreSQL runner in the published namespace.
func (s StoreSet) UserAnonymizationUpdateSnapshotMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.session == nil || !f.session.updateSnapshotAnonymization {
		return nil, identity.UnavailableError{}
	}
	return userAnonymizationUpdateSnapshotMigrationSource(f.session.deviceHistorySchema), nil
}

// UserAnonymizationUpdateSnapshotWorker borrows the initialized primary graph
// for bounded disposal of committed update snapshots without background work.
type UserAnonymizationUpdateSnapshotWorker struct{ service UserAnonymizationService }

// UserAnonymizationUpdateSnapshots returns the separately opted-in worker.
func (f FeatureSet) UserAnonymizationUpdateSnapshots() (*UserAnonymizationUpdateSnapshotWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	n := f.state.features.userAnonymization
	if n == nil || n.updateSnapshots == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationUpdateSnapshotWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep uses the original admitted scope from trusted dispatch. Native storage
// checks current hold and original outcome; this operation neither acknowledges
// other session artifacts nor moves the user to a terminal state.
func (w *UserAnonymizationUpdateSnapshotWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (sessionpg.SessionUpdateSnapshotSweepResult, error) {
	var zero sessionpg.SessionUpdateSnapshotSweepResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if n.updateSnapshots == nil {
		return zero, identity.UnavailableError{}
	}
	return n.updateSnapshots.Sweep(ctx, scope, limit)
}
