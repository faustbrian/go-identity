package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeOTPConsumerOperations returns the phone enrollment
// confirmation, the consuming operation this service owns.
func (s *PhoneVerificationService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	state := s.state()
	if state == nil || state.config().Issuer == nil {
		return nil
	}
	return []identity.FeatureOperation{phoneVerificationOperation()}
}

// RecoverUserAnonymizeOTPConsumer settles a pending phone enrollment
// confirmation for the trusted anonymization worker. Its admission
// participant and the native OTP owner recover from durable state alone, so
// a recovery-only coordinator needs no original session, CSRF or code; the
// kernel only rolls the command back or replays its stored terminal.
func (s *PhoneVerificationService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s.UserAnonymizeOTPConsumerOperations() == nil {
		return invalidOTPConsumerRecovery()
	}
	state := s.state()
	if state == nil {
		return invalidOTPConsumerRecovery()
	}
	coordinator, err := state.confirmationRecoveryCoordinator()
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	return coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}

// confirmationRecoveryCoordinator builds the confirmation coordinator for
// recovery only: the admission phase without source, and the native OTP
// owner's recovery contributor.
func (s *phoneVerificationService) confirmationRecoveryCoordinator() (*kernel.Coordinator, error) {
	recovery, err := s.config().Issuer.NewConfirmationRecoveryContributor()
	if err != nil {
		return nil, err
	}
	coordinator, _, err := s.coordinator(&phoneConfirmationPhase{service: s}, recovery)
	return coordinator, err
}
