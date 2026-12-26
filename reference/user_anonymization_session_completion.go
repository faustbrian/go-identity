package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationSessionCompletionConfig selects independent evidence keys
// for the PostgreSQL session consumer. Keep original versions available for
// historical status and exact retry. The native worker copies the key map.
type UserAnonymizationSessionCompletionConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	// EnableOwnerApplication selects a separate owner action and its native
	// migration. Complete never invokes the owner application implicitly.
	EnableOwnerApplication bool
}

func validateUserAnonymizationSessionCompletion(config *UserAnonymizationConfiguration) error {
	if config.SessionCompletion == nil {
		return nil
	}
	if !config.EnableSessionPayloadSweep || !config.EnableAccountMemberSweep || !config.EnableLastLoginMethodSweep ||
		!config.EnableUpdateSnapshotSweep || !config.EnableRotationSnapshotSweep || !config.EnableOrganizationSelectionSweep ||
		!config.EnableSSORecoverySessionSweep || !config.EnableSSOPreAuthSweep {
		return identity.InvalidInputError{Field: "reference_user_anonymization_session_completion"}
	}
	return nil
}

// UserAnonymizationSessionCompletionWorker borrows the initialized primary
// graph. It starts no jobs and cannot finalize an account or acknowledge Valkey.
type UserAnonymizationSessionCompletionWorker struct{ service UserAnonymizationService }

// UserAnonymizationSessionCompletion returns the explicitly selected Go worker.
func (f FeatureSet) UserAnonymizationSessionCompletion() (*UserAnonymizationSessionCompletionWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	n := f.state.features.userAnonymization
	if n == nil || n.sessionCompletion == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationSessionCompletionWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Complete records the session consumer's acknowledgement only if the original
// admitted generation has no current hold and every selected native history is
// drained. Use a scope from trusted dispatch, not from an HTTP request.
func (w *UserAnonymizationSessionCompletionWorker) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (sessionpg.SessionAnonymizationCompletionResult, error) {
	var zero sessionpg.SessionAnonymizationCompletionResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if n.sessionCompletion == nil {
		return zero, identity.UnavailableError{}
	}
	return n.sessionCompletion.Complete(ctx, scope)
}

// Status returns authenticated historical evidence for the original scope. It
// does not grant current authority or imply that anonymization is terminal.
func (w *UserAnonymizationSessionCompletionWorker) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if n.sessionCompletion == nil {
		return zero, identity.UnavailableError{}
	}
	return n.sessionCompletion.Status(ctx, scope)
}

// ApplyToOwner lets trusted dispatch record the original completed session
// acknowledgement in the identity owner's pending generation. Application must
// be enabled separately; no account or other consumer state changes.
func (w *UserAnonymizationSessionCompletionWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeSession, error) {
	ctx, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeSession{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(application.Apply(ctx, scope))
}

// ApplicationStatus reads only the owner's retained application for the
// trusted exact scope; it neither runs Complete nor applies a receipt.
func (w *UserAnonymizationSessionCompletionWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeSession, error) {
	ctx, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeSession{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(application.Status(ctx, scope))
}

func (w *UserAnonymizationSessionCompletionWorker) enterApplication(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *kernel.UserAnonymizeSessionApplication, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if n.sessionApplication == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return ctx, done, n.sessionApplication, nil
}

func sessionCompletionStorageGuard(schema string) migrationGuard {
	return migrationGuard{version: 1, schema: schema, tables: []string{"user_anonymize_acknowledgements"}}
}

func sessionApplicationStorageGuard() migrationGuard {
	return migrationGuard{version: 1, schema: "identity", tables: []string{"user_anonymize_consumer_applications"}}
}

func (n *userAnonymizationState) sessionCompletionMigration(ctx context.Context) ([]migrations.Migration, error) {
	return (sessionpg.UserAnonymizeSessionAcknowledgementMigrationSource{Schema: n.sessionCompletionSchema, Version: 1}).Load(ctx)
}
