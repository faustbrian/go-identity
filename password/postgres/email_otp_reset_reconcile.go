package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// recoveryCoordinator builds the email OTP reset completion coordinator for
// recovery only. Its contributors recover from durable state alone (the
// replacement, session revocation and OTP consumption), so no original
// request, browser or reset origin is needed and one coordinator serves
// every command. It drives only the kernel's rollback or stored-terminal
// replay.
func (s *EmailOTPResetService) recoveryCoordinator() (*kernel.Coordinator, kernel.FeatureRegistration, error) {
	if s == nil || s.base == nil || s.codes == nil {
		return nil, kernel.FeatureRegistration{}, password.ErrPasswordWork
	}
	store, err := s.codes.NewEmailPasswordResetContributor()
	if err != nil {
		return nil, kernel.FeatureRegistration{}, err
	}
	p := &resetCompletionPhase{selection: &emailOTPResetCompletion{service: s, otp: store}}
	coordinator, _, err := s.base.completionCoordinator(p)
	if err != nil {
		return nil, kernel.FeatureRegistration{}, err
	}
	return coordinator, kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: identity.OTPPasswordResetOperation()}, nil
}

// ReconcileAbandonedEmailOTPResetCompletions settles, for a trusted worker,
// one bounded page (limit 1..64) of email OTP password reset completions
// whose lease expired with no retry, resuming after the cursor, in one
// transaction. Each is rolled back to an aborted terminal (or replays one
// stored before the call); none commits a new effect. Keep the returned
// cursor until More is false, then start again from the zero cursor.
func (s *EmailOTPResetService) ReconcileAbandonedEmailOTPResetCompletions(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (AbandonedCompletionReconcileResult, kernel.AbandonedFeaturePage, error) {
	if ctx == nil {
		return AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, password.ErrPasswordWork
	}
	coordinator, feature, err := s.recoveryCoordinator()
	if err != nil {
		return AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, err
	}
	return reconcileAbandonedCompletions(ctx, s.base.pool, s.base.config().Repository.MaximumDuration, sharedAbandonedCoordinator(coordinator), feature, after, limit)
}

// UserAnonymizeOTPConsumerOperations returns the email OTP password reset
// completion, the consuming operation this service owns.
func (s *EmailOTPResetService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil || s.base == nil || s.codes == nil {
		return nil
	}
	return []identity.FeatureOperation{identity.OTPPasswordResetOperation()}
}

// RecoverUserAnonymizeOTPConsumer settles a pending completion for the
// trusted anonymization worker with the recovery-only coordinator.
func (s *EmailOTPResetService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s.UserAnonymizeOTPConsumerOperations() == nil {
		return invalidOTPConsumerRecovery()
	}
	coordinator, _, err := s.recoveryCoordinator()
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	return coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}
