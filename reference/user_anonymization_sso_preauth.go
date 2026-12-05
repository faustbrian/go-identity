package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationSSOPreAuthMigrationNamespace owns the concurrent browser
// recipient index, separate from the transactional disposition and projection.
const UserAnonymizationSSOPreAuthMigrationNamespace = "identity_sso_preauth_cleanup"

// UserAnonymizationSSOPreAuthMigrationSource exposes the native concurrent
// index independently of cleanup activation. Apply transactional history first.
func (s StoreSet) UserAnonymizationSSOPreAuthMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.session == nil || !f.session.ssoRecoveryPreAuthAnonymization || f.session.ssoRecoveryHistorySchema == "" {
		return nil, identity.UnavailableError{}
	}
	return ssoPreAuthIndexSource(f.session.ssoRecoveryHistorySchema), nil
}

func ssoPreAuthIndexSource(schema string) migrations.Source {
	return sessionpg.UserAnonymizeSSOPreAuthRecipientIndexMigrationSource{Schema: schema, Version: 1}
}

func (s StoreSet) ssoPreAuthAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || !f.session.ssoRecoveryPreAuthAnonymization {
		return catalog, nil
	}
	schema := f.session.ssoRecoveryHistorySchema
	const owner ModuleID = "identity/session/postgres"
	transactional, err := (sessionpg.UserAnonymizeSSOPreAuthDispositionMigrationSource{Schema: schema, Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	projector, err := (sessionpg.UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource{Schema: schema, Version: 3}).Load(ctx)
	if err != nil {
		return nil, err
	}
	index, err := ssoPreAuthIndexSource(schema).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_sso_preauth_disposition", history: append(transactional, projector...),
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner, 3: owner}, guards: []migrationGuard{
			{version: 2, schema: schema, constraints: []string{"preauth_transactions.preauth_transactions_record_disposition"}},
			{version: 3, schema: schema, functions: []string{"sso_preauth_recipient_id"}},
		},
	}, migrationHistory{
		namespace: UserAnonymizationSSOPreAuthMigrationNamespace, history: index, owners: map[migrations.Version]ModuleID{1: owner},
		nativeOnly: true, nativeAfterReference: true, guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"preauth_transactions_sso_recipient_order"}}},
	}), nil
}

// UserAnonymizationSSOPreAuthWorker borrows the initialized primary graph. It
// starts no background work and does not enable any browser endpoints.
type UserAnonymizationSSOPreAuthWorker struct{ service UserAnonymizationService }

// UserAnonymizationSSOPreAuth exposes the separately opted-in browser worker.
func (f FeatureSet) UserAnonymizationSSOPreAuth() (*UserAnonymizationSSOPreAuthWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	n := f.state.features.userAnonymization
	if n == nil || n.ssoPreAuth == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationSSOPreAuthWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases eligible browser data for the exact admitted cascade without
// acknowledging the session consumer or changing the user's lifecycle state.
func (w *UserAnonymizationSSOPreAuthWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (sessionpg.SSOPreAuthSweepResult, error) {
	var zero sessionpg.SSOPreAuthSweepResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if n.ssoPreAuth == nil {
		return zero, identity.UnavailableError{}
	}
	return n.ssoPreAuth.Sweep(ctx, scope, limit)
}
