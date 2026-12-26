package postgres

import (
	"context"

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
