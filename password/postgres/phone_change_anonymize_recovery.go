package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeOTPConsumerOperations returns the phone change update, the
// consuming operation this service owns.
func (s *PhoneChangeService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	state := s.state()
	if state == nil || state.config().Issuer == nil {
		return nil
	}
	return (*phoneChangeUpdatePhase)(nil).FeatureOperations()
}

// RecoverUserAnonymizeOTPConsumer settles a pending phone change update for
// the trusted anonymization worker with a recovery-only coordinator: the
// update proof, OTP owner, counter and notice participants recover from
// durable state, so no original session, CSRF, proof or code is needed.
func (s *PhoneChangeService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s.UserAnonymizeOTPConsumerOperations() == nil {
		return invalidOTPConsumerRecovery()
	}
	state := s.state()
	if state == nil {
		return invalidOTPConsumerRecovery()
	}
	coordinator, err := state.updateRecoveryCoordinator()
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	return coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}

// updateRecoveryCoordinator builds the update coordinator for recovery only.
func (s *phoneChangeService) updateRecoveryCoordinator() (*kernel.Coordinator, error) {
	recovery, err := s.config().Issuer.NewConfirmationRecoveryContributor()
	if err != nil {
		return nil, err
	}
	coordinator, _, err := s.coordinator(&phoneChangeUpdatePhase{service: s}, recovery)
	return coordinator, err
}
