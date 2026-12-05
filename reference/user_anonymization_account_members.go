package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationAccountMemberMigrationNamespace is the stable ledger
// namespace for the native concurrent account-set subject index.
const UserAnonymizationAccountMemberMigrationNamespace = "identity_session_account_set_anonymization"

const userAnonymizationAccountMemberMigrationVersion = 1

func userAnonymizationAccountMemberMigrationSource(schema string) migrations.Source {
	return sessionpg.UserAnonymizeAccountMemberMigrationSource{Schema: schema, Version: userAnonymizationAccountMemberMigrationVersion}
}

// UserAnonymizationAccountMemberMigrationSource returns selected native index
// history, even when cleanup is disabled. Install the transactional Reference
// plan first and use the native PostgreSQL runner in the published namespace;
// the concurrent index cannot run inside a Reference migration command.
func (s StoreSet) UserAnonymizationAccountMemberMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.session == nil || !f.session.accountSetAnonymization {
		return nil, identity.UnavailableError{}
	}
	return userAnonymizationAccountMemberMigrationSource(f.session.accountSetSchema), nil
}

// UserAnonymizationAccountMemberWorker borrows the initialized primary graph
// for bounded account-set membership cleanup. It owns no background work.
type UserAnonymizationAccountMemberWorker struct{ service UserAnonymizationService }

// UserAnonymizationAccountMembers returns the separately opted-in worker.
func (f FeatureSet) UserAnonymizationAccountMembers() (*UserAnonymizationAccountMemberWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	n := f.state.features.userAnonymization
	if n == nil || n.members == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationAccountMemberWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep uses the original admitted scope from trusted worker dispatch. The
// primary rechecks legal hold and the retained contract in the same mutation
// transaction. Draining memberships does not acknowledge the session owner.
func (w *UserAnonymizationAccountMemberWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (sessionpg.AccountMemberSweepResult, error) {
	var zero sessionpg.AccountMemberSweepResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if n.members == nil {
		return zero, identity.UnavailableError{}
	}
	return n.members.Sweep(ctx, scope, limit)
}
