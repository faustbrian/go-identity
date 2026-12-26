package reference

import (
	"context"
	"maps"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// UserAnonymizationSessionCacheMigrationNamespace owns the concurrent retained
// issuance index. Apply it in the native runner after Reference's plan.
const UserAnonymizationSessionCacheMigrationNamespace = "identity_session_cache_anonymization_targets"

type userAnonymizationSessionCacheState struct {
	repository   sessionpg.Config
	contract     kernel.StatusConsumerContract
	retention    uint64
	targets      *sessionpg.AnonymizedSessionCacheTargetReader
	worker       *sessionpg.AnonymizedSessionCacheInvalidator
	signing      *sessionpg.SessionCacheAnonymizationCompletionConfiguration
	completion   *sessionpg.AnonymizedSessionCacheCompletion
	applyToOwner bool
	application  *kernel.UserAnonymizeSessionCacheApplication
}

func newUserAnonymizationSessionCacheState(pool *database.Pool, config sessionpg.Config, contract kernel.StatusConsumerContract, retention uint64, signing *sessionpg.SessionCacheAnonymizationCompletionConfiguration) (*userAnonymizationSessionCacheState, error) {
	targets, err := sessionpg.NewAnonymizedSessionCacheTargetReader(pool, config, contract, retention)
	if err != nil {
		return nil, err
	}
	state := &userAnonymizationSessionCacheState{repository: config, contract: contract, retention: retention, targets: targets}
	if signing != nil {
		if signing.CurrentKeyVersion == 0 || len(signing.RetainedKeys) > 64 || signing.RetainedKeys[signing.CurrentKeyVersion] == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_session_cache_acknowledgement"}
		}
		state.signing = &sessionpg.SessionCacheAnonymizationCompletionConfiguration{CurrentKeyVersion: signing.CurrentKeyVersion, RetainedKeys: maps.Clone(signing.RetainedKeys)}
	}
	return state, nil
}

func (s *userAnonymizationSessionCacheState) targetSource() migrations.Source {
	return sessionpg.UserAnonymizeCacheTargetMigrationSource{Schema: s.repository.Schema, Version: 1}
}

// UserAnonymizationSessionCacheMigrationSource returns the selected concurrent
// index source without connecting to Valkey or starting a worker.
func (s StoreSet) UserAnonymizationSessionCacheMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || f.userAnonymization.sessionCacheCleanup == nil {
		return nil, identity.UnavailableError{}
	}
	return f.userAnonymization.sessionCacheCleanup.targetSource(), nil
}

// UserAnonymizationSessionCacheWorker borrows the graph's ordinary Valkey
// cache. Owner application is distinct and opt-in. It never finalizes the user.
type UserAnonymizationSessionCacheWorker struct{ service UserAnonymizationService }

// UserAnonymizationSessionCacheInvalidation returns the explicitly selected Go
// worker. Operations are denied until the graph's startup completes.
func (f FeatureSet) UserAnonymizationSessionCacheInvalidation() (*UserAnonymizationSessionCacheWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.sessionCacheCleanup == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationSessionCacheWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Invalidate discards a bounded page of original session IDs from the selected
// cache and records only confirmed effects. Scope must come from trusted
// dispatch; a current legal hold does not retain positive authorization.
func (w *UserAnonymizationSessionCacheWorker) Invalidate(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (sessionpg.SessionCacheInvalidationProgress, error) {
	ctx, done, cache, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return sessionpg.SessionCacheInvalidationProgress{}, err
	}
	defer done()
	return cache.worker.Invalidate(ctx, scope, limit)
}

// Status returns durable progress for the trusted scope without cache I/O.
func (w *UserAnonymizationSessionCacheWorker) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (sessionpg.SessionCacheInvalidationProgress, error) {
	ctx, done, cache, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return sessionpg.SessionCacheInvalidationProgress{}, err
	}
	defer done()
	return cache.worker.Status(ctx, scope)
}

// Acknowledge signs only the original exhausted invalidation checkpoint when
// separately selected. It performs no cache I/O or identity-owner settlement.
func (w *UserAnonymizationSessionCacheWorker) Acknowledge(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (sessionpg.SessionCacheAnonymizationCompletionResult, error) {
	ctx, done, cache, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return sessionpg.SessionCacheAnonymizationCompletionResult{}, err
	}
	defer done()
	if cache.completion == nil {
		return sessionpg.SessionCacheAnonymizationCompletionResult{}, identity.UnavailableError{}
	}
	return cache.completion.Complete(ctx, scope)
}

// AcknowledgementStatus authenticates the original retained evidence for the
// selected exact scope without repeating invalidation or signing.
func (w *UserAnonymizationSessionCacheWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	ctx, done, cache, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	if cache.completion == nil {
		return identity.LifecycleAcknowledgementV1{}, identity.UnavailableError{}
	}
	return cache.completion.Status(ctx, scope)
}

// ApplyToOwner explicitly records the signed Valkey acknowledgement for the
// trusted admitted scope. It neither contacts Valkey nor completes the account.
func (w *UserAnonymizationSessionCacheWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeSession, error) {
	ctx, done, cache, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeSession{}, err
	}
	defer done()
	if cache.application == nil {
		return kernel.AppliedUserAnonymizeSession{}, identity.UnavailableError{}
	}
	return userAnonymizationOwnerApplication(cache.application.Apply(ctx, scope))
}

// ApplicationStatus reads only the original Valkey owner application when
// separately selected. It does not reapply the acknowledgement.
func (w *UserAnonymizationSessionCacheWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeSession, error) {
	ctx, done, cache, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeSession{}, err
	}
	defer done()
	if cache.application == nil {
		return kernel.AppliedUserAnonymizeSession{}, identity.UnavailableError{}
	}
	return userAnonymizationOwnerApplication(cache.application.Status(ctx, scope))
}

func (w *UserAnonymizationSessionCacheWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *userAnonymizationSessionCacheState, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if n.sessionCacheCleanup == nil || n.sessionCacheCleanup.worker == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return ctx, done, n.sessionCacheCleanup, nil
}

func sessionCacheInvalidationStorageGuard(schema string) migrationGuard {
	return migrationGuard{version: 1, schema: schema, tables: []string{"user_anonymize_cache_progress"}}
}

func sessionCacheAcknowledgementStorageGuard(schema string) migrationGuard {
	return migrationGuard{version: 1, schema: schema, tables: []string{"user_anonymize_cache_acknowledgements"}}
}
