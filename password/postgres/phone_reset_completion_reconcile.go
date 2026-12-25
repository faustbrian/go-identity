package passwordpostgres

import (
	"context"
	"errors"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func phoneResetCompletionFeature() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: (*phoneResetCompletionPhase)(nil).Descriptor(), Operation: phonePasswordResetOperation()}
}

// recoveryCoordinator rebuilds the completion coordinator for recovery only,
// from the original's retained binding: its service-account caller at the
// current admission policy revision and its resolved user. It drives only the
// kernel's rollback or stored-terminal replay, never a new commit.
func (s *phoneResetCompletionService) recoveryCoordinator(b identity.CommandBinding) (*kernel.Coordinator, error) {
	n := s.native
	if n.primary.c.Coordinator.AdmissionPolicy == nil {
		return nil, password.ErrPasswordWork
	}
	if b.ActorKind != authorization.SubjectServiceAccount || b.OperationID != phonePasswordResetOperation().OperationID {
		return nil, identity.ForbiddenError{}
	}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(n.primary.c.Coordinator.AdmissionPolicy.PolicyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(b.ActorID)},
		Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user"},
	}}
	admitted, err := newPhonePasswordRecoveryRisk(n.primary.pool, n.c.Risk, caller, b.UserID)
	if err != nil {
		return nil, err
	}
	return s.coordinator(&phoneResetCompletionPhase{}, admitted)
}

// ReconcileAbandonedPhoneResetCompletions settles, for a trusted worker,
// one bounded page (limit 1..64) of phone password reset completions whose
// lease expired with no retry, resuming after the cursor, in one
// transaction. Each is rolled back to an aborted terminal (or replays one
// stored before the call) by a coordinator rebuilt from its retained
// binding; none commits a new effect. Keep the returned cursor until More is
// false, then start again from the zero cursor.
func (s *PhonePasswordResetService) ReconcileAbandonedPhoneResetCompletions(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (AbandonedCompletionReconcileResult, kernel.AbandonedFeaturePage, error) {
	if ctx == nil || s == nil || s.read == nil || s.read() == nil {
		return AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, password.ErrPasswordWork
	}
	native := s.read()
	feature := phoneResetCompletionFeature()
	coordinatorFor := func(ctx context.Context, tx pgx.Tx, original identity.CommandID) (*kernel.Coordinator, error) {
		b, err := kernel.ReadAbandonedFeatureBinding(ctx, tx, original, feature)
		if err != nil {
			return nil, err
		}
		return native.recoveryCoordinator(b)
	}
	n := native.native
	return reconcileAbandonedCompletions(ctx, n.primary.pool, n.primary.c.Repository.MaximumDuration, coordinatorFor, feature, after, limit)
}

// UserAnonymizeOTPConsumerOperations returns the phone password reset
// completion, the consuming operation this service owns.
func (s *PhonePasswordResetService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil || s.read == nil || s.read() == nil {
		return nil
	}
	return []identity.FeatureOperation{phonePasswordResetOperation()}
}

// RecoverUserAnonymizeOTPConsumer settles a pending completion for the
// trusted anonymization worker with a coordinator rebuilt from the
// original's retained binding. A live lease answers InProgress unchanged; an
// original that settled after selection needs nothing and returns no error.
func (s *PhonePasswordResetService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s.UserAnonymizeOTPConsumerOperations() == nil {
		return invalidOTPConsumerRecovery()
	}
	b, err := kernel.ReadAbandonedFeatureBinding(ctx, tx, original, phoneResetCompletionFeature())
	if errors.Is(err, kernel.ErrAbandonedFeatureSettled) {
		// Settled since the worker selected it: nothing is left to recover,
		// and its stored terminal answers any replay. The worker's next pass
		// no longer sees it pending.
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, nil
	}
	var live identity.InProgressError
	if errors.As(err, &live) {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{Receipt: identity.CommandResult{Outcome: identity.CommitOutcomeInProgress, RetryAfter: live.RetryAfter}}, nil
	}
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	if b.TenantID != scope.TenantID || b.UserID != scope.UserID {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, identity.ForbiddenError{}
	}
	coordinator, err := s.read().recoveryCoordinator(b)
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	return coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}
