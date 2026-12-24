package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeOTPConsumerOperations returns the secondary OTP login
// completion, the consuming operation this service owns.
func (s *PasswordOTPLoginCompletionService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil || s.state == nil || s.state() == nil {
		return nil
	}
	return []identity.FeatureOperation{passwordOTPCompletionOperation()}
}

// RecoverUserAnonymizeOTPConsumer settles a pending secondary OTP login
// completion for the trusted anonymization worker, with the registry its own
// recovery composes.
func (s *PasswordOTPLoginCompletionService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s.UserAnonymizeOTPConsumerOperations() == nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, identity.InvalidInputError{Field: "reference_password_otp_anonymize_recovery"}
	}
	p := &passwordOTPCompletionPhase{state: s.state()}
	if err := p.compose(); err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	return p.coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}

var (
	_ otppg.UserAnonymizeOTPConsumerRecoverer = (*PasswordOTPLoginCompletionService)(nil)
	_ otppg.UserAnonymizeOTPConsumerRecoverer = (*passwordpg.KeyedFirstPasswordService)(nil)
)
