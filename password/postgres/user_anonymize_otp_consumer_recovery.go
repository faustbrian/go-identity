package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func invalidOTPConsumerRecovery() (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, identity.InvalidInputError{Field: "password_anonymize_otp_consumer_recovery"}
}

// UserAnonymizeOTPConsumerOperations returns the OTP-confirmed first password
// set, the consuming operation this service owns.
func (s *KeyedFirstPasswordService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil || s.native == nil || s.native.read == nil || s.native.read() == nil || s.config == nil {
		return nil
	}
	return []identity.FeatureOperation{kernel.FirstPasswordRegistration().Operation}
}

// RecoverUserAnonymizeOTPConsumer settles a pending first password set for
// the trusted anonymization worker, with the coordinator its own recovery
// builds, so the original's contributors decide the outcome.
func (s *KeyedFirstPasswordService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s.UserAnonymizeOTPConsumerOperations() == nil {
		return invalidOTPConsumerRecovery()
	}
	c, _, err := s.coordinator(nil)
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	return c.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}
