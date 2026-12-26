package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPasswordCompletionMigrationNamespace owns the retained
// native identity/password anonymization acknowledgement table.
const UserAnonymizationPasswordCompletionMigrationNamespace = "identity_password_anonymization_completion"

// UserAnonymizationPasswordCompletionConfig selects the native identity/password
// checkpoint, recorded once the Password residue gate is clear, and its owner
// application. It needs a composed native password signin, whose repository
// the checkpoint reads. It is opt-in, but identity/password is frozen into
// every cascade, so settlement stays pending until it is selected. It adds no
// routes or automatic dispatch.
type UserAnonymizationPasswordCompletionConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

type passwordCompletionState struct {
	completion  *passwordpg.AnonymizedPasswordCompletion
	application *kernel.UserAnonymizePasswordApplication
}

func composeUserAnonymizationPasswordCompletion(c StoreConfiguration, d ReferenceDependencies, n *UserAnonymizationConfiguration, maximum time.Duration, historical *passwordpg.PhonePasswordResetRequestService) (*passwordCompletionState, error) {
	keys := n.PasswordCompletion
	if keys == nil {
		return nil, nil
	}
	if c.PasswordSignin == nil {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_password_completion"}
	}
	completion, err := passwordpg.NewAnonymizedPasswordCompletion(d.PostgreSQL, passwordpg.PasswordAnonymizationCompletionConfiguration{
		Repository: c.PasswordSignin.Native.Repository, ConsumerContract: n.ConsumerContracts["identity/password"],
		RetentionPolicyVersion: n.RetentionPolicyVersion, CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys,
		HistoricalPhoneResetInputs: historical,
	})
	if err != nil {
		return nil, err
	}
	// The owner application borrows the same native checkpoint as its
	// trusted source, under the same contract and retention.
	application, err := kernel.NewUserAnonymizePasswordApplication(d.PostgreSQL, kernel.UserAnonymizePasswordApplicationConfig{
		ConsumerContract: n.ConsumerContracts["identity/password"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		MaximumDuration: maximum, Completion: completion,
	})
	if err != nil {
		return nil, err
	}
	return &passwordCompletionState{completion: completion, application: application}, nil
}

func (s *passwordCompletionState) migration(ctx context.Context) ([]migrations.Migration, error) {
	return (passwordpg.UserAnonymizeCompletionMigrationSource{Version: 1}).Load(ctx)
}

func passwordCompletionStorageGuard() migrationGuard {
	return migrationGuard{version: 1, schema: "identity_password", tables: []string{"user_anonymize_acknowledgements"},
		functions: []string{"keep_user_anonymize_acknowledgement"}}
}

// UserAnonymizationPasswordCompletionWorker records and applies the sole
// identity/password checkpoint. Run the selected Password erasure workers
// until they drain, then Complete, then ApplyToOwner.
type UserAnonymizationPasswordCompletionWorker struct {
	service UserAnonymizationService
}

// UserAnonymizationPasswordCompletion returns the explicitly selected
// identity/password checkpoint and owner application.
func (f FeatureSet) UserAnonymizationPasswordCompletion() (*UserAnonymizationPasswordCompletionWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordCompletion == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordCompletionWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Complete records the sole identity/password checkpoint once the residue
// gate is clear. A Remaining result names what still blocks it: run the
// erasure workers and retry. Held means a hold. It does not finalize the
// account.
func (w *UserAnonymizationPasswordCompletionWorker) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (passwordpg.PasswordAnonymizationCompletionResult, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return passwordpg.PasswordAnonymizationCompletionResult{}, err
	}
	defer done()
	return state.completion.Complete(call, scope)
}

// CompletionStatus reads the retained native checkpoint without writing.
func (w *UserAnonymizationPasswordCompletionWorker) CompletionStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	return state.completion.Status(call, scope)
}

// ApplyToOwner records the original signed Password checkpoint for this exact
// scope in the identity owner's applications. Before any checkpoint it reports
// the retryable postgres.ErrUserAnonymizeCompletionPending class.
func (w *UserAnonymizationPasswordCompletionWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizePassword, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizePassword{}, err
	}
	defer done()
	return state.application.Apply(call, scope)
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationPasswordCompletionWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizePassword, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizePassword{}, err
	}
	defer done()
	return state.application.Status(call, scope)
}

func (w *UserAnonymizationPasswordCompletionWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *passwordCompletionState, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.passwordCompletion == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.passwordCompletion, nil
}

// A composed consumer implies its erasers: PasswordCompletion selects every
// Password erasure sweep, and so the history, that its residue gate reads.
// Each sweep's staged preparation must still be committed first, and
// readiness refuses the graph until every implied history is installed.

func (c UserAnonymizationConfiguration) passwordMaterialErasureSelected() bool {
	return c.EnablePasswordMaterialErasure || c.PasswordCompletion != nil
}

func (c UserAnonymizationConfiguration) passwordSigninRecordSweepSelected() bool {
	return c.EnablePasswordSigninRecordSweep || c.PasswordCompletion != nil
}

func (c UserAnonymizationConfiguration) passwordReauthenticationRecordSweepSelected() bool {
	return c.EnablePasswordReauthenticationRecordSweep || c.PasswordCompletion != nil
}

func (c UserAnonymizationConfiguration) passwordMFAPrimarySweepSelected() bool {
	return c.EnablePasswordMFAPrimarySweep || c.PasswordCompletion != nil
}

// passwordOwnerApplicationMissing reports a composed owner chain without the
// Password owner application. Settlement then stays pending, fail closed.
func (n *userAnonymizationState) passwordOwnerApplicationMissing() bool {
	return n.ownerApplicationsComposed() && n.passwordCompletion == nil
}
