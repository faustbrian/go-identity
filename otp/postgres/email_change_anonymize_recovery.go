package postgres

import (
	"context"
	"errors"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

var _ UserAnonymizeOTPConsumerRecoverer = (*EmailChangeService)(nil)

// UserAnonymizeOTPConsumerOperations returns the email OTP primary change
// confirmation, the consuming operation this service owns.
func (s *EmailChangeService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil || s.base == nil || s.notice == nil {
		return nil
	}
	return []identity.FeatureOperation{emailChangeOperation()}
}

// RecoverUserAnonymizeOTPConsumer settles a pending email OTP primary change
// for the trusted anonymization worker with a recovery-only coordinator. Its
// directory, audit, lifecycle, OTP and notice participants recover from
// durable state, so no original session, change origin or code is needed;
// the kernel only rolls the command back or replays its stored terminal.
func (s *EmailChangeService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s.UserAnonymizeOTPConsumerOperations() == nil {
		return invalidConsumerRecovery()
	}
	coordinator, err := s.recoveryCoordinator()
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	return coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}

// recoveryCoordinator registers the change confirmation's contributors as the
// completion does, with an empty change origin that only selects the change
// operation. That origin can admit nothing: preparation and execution of a
// change confirmation need the real origin and refuse before any effect.
func (s *EmailChangeService) recoveryCoordinator() (*kernel.Coordinator, error) {
	base := *s.base
	base.change = &email.ChangeOrigin{}
	base.notificationOwner = s.notice
	base.prepareNotification = nil
	owner := *s.base.sender.owner.store
	owner.send = nil
	base.owner = &owner
	owner.emailVerify = &emailVerificationPhase{service: &base}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{base.profile.repository, audits, lifecycle, &owner, s.notice})
	if err != nil {
		return nil, err
	}
	return kernel.NewCoordinator(base.sender.pool, registry, s.coordinator)
}

// AbandonedEmailChangeReconcileResult counts one page of a reconciliation
// pass. Settled commands ended aborted or replayed a stored terminal;
// InProgress ones held a live lease again. Unsettleable ones were refused
// with a typed error (a would-be new commit, another registration's scope
// or plan) and stay unchanged; Contended ones failed with anything else.
type AbandonedEmailChangeReconcileResult struct {
	Settled, InProgress, Contended, Unsettleable int
}

// ReconcileAbandonedEmailOTPChanges settles, for a trusted worker, one
// bounded page (limit 1..64) of email OTP primary change confirmations whose
// lease expired with no retry, resuming after the cursor, in one transaction.
// Each is rolled back to an aborted terminal (or replays one stored before
// the call) by the recovery-only coordinator; none commits a new effect.
// Keep the returned cursor until More is false, then restart from the zero
// cursor.
func (s *EmailChangeService) ReconcileAbandonedEmailOTPChanges(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (out AbandonedEmailChangeReconcileResult, page kernel.AbandonedFeaturePage, err error) {
	if ctx == nil || s.UserAnonymizeOTPConsumerOperations() == nil || limit < 1 || limit > 64 {
		return out, page, ErrInvalidCommand
	}
	coordinator, err := s.recoveryCoordinator()
	if err != nil {
		return out, page, err
	}
	feature := kernel.FeatureRegistration{Contributor: s.base.sender.owner.store.Descriptor(), Operation: emailChangeOperation()}
	call, cancel := context.WithTimeout(ctx, s.base.sender.timeout)
	defer cancel()
	tx, err := s.base.sender.pool.Raw().Begin(call)
	if err != nil {
		return out, page, challengeFailure(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- release the reconcile transaction even after caller cancellation.
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	page, err = kernel.SelectAbandonedFeatureCommands(call, tx, feature.Operation.OperationID, after, limit)
	if err != nil {
		return out, kernel.AbandonedFeaturePage{}, err
	}
	for _, original := range page.Originals {
		recovered, err := coordinator.RecoverAbandonedFeatureCommand(call, tx, original, feature)
		switch {
		case err == nil && recovered.Settled:
			out.Settled++
		case err == nil && recovered.InProgress, errors.As(err, new(identity.InProgressError)):
			out.InProgress++
		case errors.As(err, new(identity.ConflictError)), errors.As(err, new(identity.ForbiddenError)), errors.As(err, new(identity.InvalidInputError)):
			out.Unsettleable++
		default:
			out.Contended++
		}
	}
	if err := tx.Commit(call); err != nil {
		return AbandonedEmailChangeReconcileResult{}, kernel.AbandonedFeaturePage{}, challengeFailure(call)
	}
	return out, page, nil
}
