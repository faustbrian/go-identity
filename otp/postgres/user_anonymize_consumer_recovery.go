package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeOTPConsumerRecoverer settles a pending OTP consuming command of
// the operations it owns through its own kernel coordinator and registry, for
// the trusted anonymization worker. Operations names exactly the consuming
// feature operations it can recover, so a composition routes each pending
// command by its retained identity and refuses a collision.
type UserAnonymizeOTPConsumerRecoverer interface {
	UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation
	RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error)
}

var (
	_ UserAnonymizeOTPConsumerRecoverer = (*SigninService)(nil)
	_ UserAnonymizeOTPConsumerRecoverer = (*PhoneSigninService)(nil)
	_ UserAnonymizeOTPConsumerRecoverer = (*EmailVerificationService)(nil)
	_ UserAnonymizeOTPConsumerRecoverer = (*PhoneSignupVerifyService)(nil)
)

func invalidConsumerRecovery() (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, identity.InvalidInputError{Field: "otp_anonymize_consumer_recovery"}
}

// UserAnonymizeOTPConsumerOperations returns the service's sign-in operations
// for a known user and for an anonymous flow.
func (s *SigninService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil || s.owner == nil || s.owner.signin == nil {
		return nil
	}
	return []identity.FeatureOperation{s.owner.signin.operation(identity.FeatureSubjectUser), s.owner.signin.operation(identity.FeatureSubjectAnonymousFlow)}
}

// RecoverUserAnonymizeOTPConsumer recovers a pending sign-in consuming command.
// The coordinator is chosen by composition, never by retrying on failure: a
// phone service with TOTP continuation recovers every one of its sign-ins
// with its MFA recovery registry, which admits both its single-factor and
// continuation plans (the MFA service refuses CAPTCHA, so that registry is a
// superset of its ordinary one); every other service uses its coordinator.
func (s *SigninService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s == nil || s.coordinator == nil {
		return invalidConsumerRecovery()
	}
	if s.phoneMFA != nil {
		if s.phoneMFA.recovery == nil {
			return invalidConsumerRecovery()
		}
		return s.phoneMFA.recovery.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
	}
	return s.coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}

// UserAnonymizeOTPConsumerOperations returns the phone sign-in operations.
func (s *PhoneSigninService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil {
		return nil
	}
	return s.signin.UserAnonymizeOTPConsumerOperations()
}

// RecoverUserAnonymizeOTPConsumer delegates to the wrapped sign-in service.
func (s *PhoneSigninService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s == nil {
		return invalidConsumerRecovery()
	}
	return s.signin.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}

// UserAnonymizeOTPConsumerOperations returns the configured verification or
// change-confirmation operation.
func (s *EmailVerificationService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil || s.coordinator == nil {
		return nil
	}
	return []identity.FeatureOperation{s.operation()}
}

// RecoverUserAnonymizeOTPConsumer recovers with the service's coordinator.
func (s *EmailVerificationService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s == nil || s.coordinator == nil {
		return invalidConsumerRecovery()
	}
	return s.coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}

// UserAnonymizeOTPConsumerOperations returns the phone signup verification
// operation.
func (s *PhoneSignupVerifyService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil || s.read == nil || s.read() == nil {
		return nil
	}
	return []identity.FeatureOperation{kernel.PhoneSignupVerifyRegistration().Operation}
}

// RecoverUserAnonymizeOTPConsumer recovers with a registry built exactly as
// the service's own verification recovery builds it.
func (s *PhoneSignupVerifyService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s == nil || s.read == nil || s.read() == nil {
		return invalidConsumerRecovery()
	}
	service := s.read()
	coordinator, _, err := service.coordinator(&phoneSignupVerifyExecution{service: service})
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	return coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}
