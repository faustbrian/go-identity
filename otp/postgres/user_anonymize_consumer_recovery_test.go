package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Uncomposed recoverers name no operation and refuse recovery.
func TestUserAnonymizeOTPConsumerRecoverersRefuseWithoutComposition(t *testing.T) {
	for name, r := range map[string]UserAnonymizeOTPConsumerRecoverer{
		"signin":       (*SigninService)(nil),
		"phone signin": (*PhoneSigninService)(nil),
		"email":        (*EmailVerificationService)(nil),
		"phone signup": (*PhoneSignupVerifyService)(nil),
		"empty signin": &SigninService{},
		"empty email":  &EmailVerificationService{},
		"empty signup": &PhoneSignupVerifyService{},
	} {
		if ops := r.UserAnonymizeOTPConsumerOperations(); len(ops) != 0 {
			t.Fatal("an uncomposed recoverer named operations", name, ops)
		}
		var invalid identity.InvalidInputError
		if _, err := r.RecoverUserAnonymizeOTPConsumer(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, "", kernel.UserAnonymizeConsumerSelection{}, nil); !errors.As(err, &invalid) {
			t.Fatal("an uncomposed recoverer ran recovery", name, err)
		}
	}
}
