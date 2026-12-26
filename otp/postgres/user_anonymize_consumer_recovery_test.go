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

// A route is the identity a pending consumer is routed by. It separates phone
// enrollment confirmation from phone signup verification, which share an
// operation ID, and the MFA OTP enrollment confirmation from the step-up,
// which differ only by the schema their journal claims retain.
func TestUserAnonymizeOTPConsumerRouteSeparatesRetainedIdentity(t *testing.T) {
	signup := UserAnonymizeOTPConsumerRouteOf(kernel.PhoneSignupVerifyRegistration().Operation)
	enrollment := UserAnonymizeOTPConsumerRouteOf(phoneConfirmationOperation())
	if signup.OperationID != enrollment.OperationID || signup == enrollment {
		t.Fatal("phone signup and enrollment confirmations were not separated by their retained identity", signup, enrollment)
	}
	confirm := UserAnonymizeOTPConsumerRouteOf(mfaEnrollmentConfirmationOperation())
	stepUp := UserAnonymizeOTPConsumerRouteOf((&MFAEnrollmentIssuer{active: true}).verificationOperation())
	if confirm == stepUp || confirm.Schema == "" || stepUp.Schema == "" {
		t.Fatal("operations that differ only by schema share a route", confirm, stepUp)
	}
	confirm.Schema, stepUp.Schema = "", ""
	if confirm != stepUp {
		t.Fatal("the MFA routes differ by more than their schema", confirm, stepUp)
	}
	// Two versions of one schema are distinct routes too.
	v1 := mfaEnrollmentConfirmationOperation()
	v2 := v1
	v2.SchemaVersion++
	if UserAnonymizeOTPConsumerRouteOf(v1) == UserAnonymizeOTPConsumerRouteOf(v2) {
		t.Fatal("two versions of one schema share a route")
	}
}
