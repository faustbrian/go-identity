package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationMFACompletionMigrationNamespace owns the retained native
// identity/mfa anonymization acknowledgement table.
const UserAnonymizationMFACompletionMigrationNamespace = "identity_mfa_anonymization_completion"

// UserAnonymizationMFACompletionConfig selects the native identity/mfa
// acknowledgement and its owner application. It requires
// EnableMFAMaterialCleanup and EnableMFAContinuationScopeSweep, whose erasers
// must leave no material before the acknowledgement can be recorded. It adds
// no routes or automatic dispatch.
type UserAnonymizationMFACompletionConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

type mfaCompletionState struct {
	completion  *mfapg.UserAnonymizeMFACompletion
	application *kernel.UserAnonymizeMFAApplication
	// otpOutputs selects the OTP send and verify output erasers, composed
	// whenever the graph enrolls OTP factors.
	otpOutputs bool
}

func composeUserAnonymizationMFACompletion(d ReferenceDependencies, n *UserAnonymizationConfiguration, maximum time.Duration, otp bool) (*mfaCompletionState, error) {
	keys := n.MFACompletion
	if keys == nil {
		return nil, nil
	}
	if !n.EnableMFAMaterialCleanup || !n.EnableMFAContinuationScopeSweep {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_mfa_completion"}
	}
	completion, err := mfapg.NewUserAnonymizeMFACompletion(d.PostgreSQL, mfapg.UserAnonymizeMFACompletionConfig{
		MaximumDuration: min(maximum, 5*time.Second), ConsumerContract: n.ConsumerContracts["identity/mfa"],
		RetentionPolicyVersion: n.RetentionPolicyVersion, CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys,
	})
	if err != nil {
		return nil, err
	}
	// The owner application borrows the same native completion as its
	// trusted source, under the same contract and retention.
	application, err := kernel.NewUserAnonymizeMFAApplication(d.PostgreSQL, kernel.UserAnonymizeMFAApplicationConfig{
		ConsumerContract: n.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		MaximumDuration: maximum, Completion: completion,
	})
	if err != nil {
		return nil, err
	}
	return &mfaCompletionState{completion: completion, application: application, otpOutputs: otp}, nil
}

func (s *mfaCompletionState) migration(ctx context.Context) ([]migrations.Migration, error) {
	return (mfapg.UserAnonymizeMFACompletionMigrationSource{Version: 1}).Load(ctx)
}

func mfaCompletionStorageGuard() migrationGuard {
	return migrationGuard{version: 1, schema: "identity_mfa", tables: []string{"user_anonymize_completions"},
		functions: []string{"keep_user_anonymize_completion"}}
}

// SweepSecurityKeys removes one bounded page of security-key mappings. The
// WebAuthn credentials themselves belong to the identity/webauthn consumer.
func (w *UserAnonymizationMFAMaterialWorker) SweepSecurityKeys(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeSecurityKeyPage) (mfapg.UserAnonymizeSecurityKeyPageResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeSecurityKeyPageResult, error) {
		return mfapg.EraseUserAnonymizeSecurityKeyPage(ctx, tx, scope, s.selection, page)
	})
}

// SweepRequestInputs erases one bounded page of the subject's sealed keyed
// MFA request inputs. Pending commands keep their inputs for their retry.
func (w *UserAnonymizationMFAMaterialWorker) SweepRequestInputs(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeRequestInputPage) (mfapg.UserAnonymizeRequestInputPageResult, error) {
	if w == nil {
		return mfapg.UserAnonymizeRequestInputPageResult{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		func(state *userAnonymizationState) bool {
			return state.mfaMaterialCleanup != nil && state.mfaCompletion != nil
		},
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (mfapg.UserAnonymizeRequestInputPageResult, error) {
			return mfapg.EraseUserAnonymizeRequestInputPage(ctx, tx, scope, state.mfaMaterialCleanup.selection, page)
		})
}

// SweepOTPOutputs erases one bounded page of the subject's OTP send and
// verify outputs. It is selected when completion runs on an OTP graph.
func (w *UserAnonymizationMFAMaterialWorker) SweepOTPOutputs(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeOTPOutputPage) (mfapg.UserAnonymizeOTPOutputPageResult, error) {
	if w == nil {
		return mfapg.UserAnonymizeOTPOutputPageResult{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		func(state *userAnonymizationState) bool {
			return state.mfaMaterialCleanup != nil && state.mfaCompletion != nil && state.mfaCompletion.otpOutputs
		},
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (mfapg.UserAnonymizeOTPOutputPageResult, error) {
			return mfapg.EraseUserAnonymizeOTPOutputPage(ctx, tx, scope, state.mfaMaterialCleanup.selection, page)
		})
}

// Complete records the sole identity/mfa acknowledgement once every MFA
// material kind is gone. A pending result means a hold or remaining material;
// run the sweeps and retry. It does not finalize the account.
func (w *UserAnonymizationMFAMaterialWorker) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (mfapg.UserAnonymizeMFACompletionResult, error) {
	call, done, state, err := w.enterCompletion(ctx, scope.TenantID)
	if err != nil {
		return mfapg.UserAnonymizeMFACompletionResult{}, err
	}
	defer done()
	return state.completion.Complete(call, scope)
}

// CompletionStatus reads the retained native acknowledgement without writing.
func (w *UserAnonymizationMFAMaterialWorker) CompletionStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	call, done, state, err := w.enterCompletion(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	return state.completion.Status(call, scope)
}

// ApplyToOwner records the original signed MFA acknowledgement for this exact
// scope in the identity owner's applications. Before any acknowledgement it
// reports the retryable postgres.ErrUserAnonymizeCompletionPending class.
func (w *UserAnonymizationMFAMaterialWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeMFA, error) {
	call, done, state, err := w.enterCompletion(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeMFA{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(state.application.Apply(call, scope))
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationMFAMaterialWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeMFA, error) {
	call, done, state, err := w.enterCompletion(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeMFA{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(state.application.Status(call, scope))
}

func (w *UserAnonymizationMFAMaterialWorker) enterCompletion(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *mfaCompletionState, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.mfaCompletion == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.mfaCompletion, nil
}
