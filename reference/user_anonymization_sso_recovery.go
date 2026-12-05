package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationSSORecoverySessionMigrationNamespace owns the concurrent
// recipient index, separate from the transactional SSO recovery disposition.
const UserAnonymizationSSORecoverySessionMigrationNamespace = "identity_sso_recovery_anonymization"

// UserAnonymizationSSORecoverySessionMigrationSource exposes the native
// recipient index independently of cleanup activation. Apply the Reference
// transactional plan first, then use the native PostgreSQL runner.
func (s StoreSet) UserAnonymizationSSORecoverySessionMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.session == nil || !f.session.ssoRecoveryAnonymization || f.session.ssoRecoveryHistorySchema == "" {
		return nil, identity.UnavailableError{}
	}
	return ssoRecoverySessionIndexSource(f.session.ssoRecoveryHistorySchema), nil
}

func ssoRecoverySessionIndexSource(schema string) migrations.Source {
	return sessionpg.UserAnonymizeSSORecoveryRecipientMigrationSource{Schema: schema, Version: 1}
}

func (s StoreSet) ssoRecoveryAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || f.session.ssoRecoveryHistorySchema == "" {
		return catalog, nil
	}
	schema := f.session.ssoRecoveryHistorySchema
	base, err := ssoRecoverySessionMigrationHistory(ctx, schema)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(catalog, func(history migrationHistory) bool { return history.namespace == base.namespace })
	if i < 0 {
		catalog = append(catalog, base)
	} else if migrationSourceDigest(catalog[i]) != migrationSourceDigest(base) {
		return nil, identity.InvalidInputError{Field: "reference_sso_recovery_history"}
	}
	if !f.session.ssoRecoveryAnonymization {
		return catalog, nil
	}
	const owner ModuleID = "identity/session/postgres"
	disposition, err := (sessionpg.UserAnonymizeSSORecoveryDispositionMigrationSource{Schema: schema, Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	indexes, err := ssoRecoverySessionIndexSource(schema).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_sso_recovery_disposition", history: disposition,
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
		guards: []migrationGuard{{version: 2, schema: schema, constraints: []string{"sso_recovery_sessions.sso_recovery_sessions_record_disposition"}}},
	}, migrationHistory{
		namespace: UserAnonymizationSSORecoverySessionMigrationNamespace, history: indexes,
		owners: map[migrations.Version]ModuleID{1: owner}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"sso_recovery_sessions_recipient_order"}}},
	}), nil
}

// UserAnonymizationSSORecoverySessionWorker borrows the initialized primary
// graph to dispose committed recovery-only payloads. It starts no background work.
type UserAnonymizationSSORecoverySessionWorker struct{ service UserAnonymizationService }

// UserAnonymizationSSORecoverySessions returns the separately opted-in worker.
func (f FeatureSet) UserAnonymizationSSORecoverySessions() (*UserAnonymizationSSORecoverySessionWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	n := f.state.features.userAnonymization
	if n == nil || n.ssoRecoverySessions == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationSSORecoverySessionWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep uses the exact admitted cascade scope. It does not activate SSO, erase
// browser pre-auth, acknowledge the session consumer or change account status.
func (w *UserAnonymizationSSORecoverySessionWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (sessionpg.SSORecoverySessionSweepResult, error) {
	var zero sessionpg.SSORecoverySessionSweepResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if n.ssoRecoverySessions == nil {
		return zero, identity.UnavailableError{}
	}
	return n.ssoRecoverySessions.Sweep(ctx, scope, limit)
}
