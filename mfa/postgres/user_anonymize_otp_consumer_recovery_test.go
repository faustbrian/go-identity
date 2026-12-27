package mfapostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// An uncomposed MFA OTP consumer names no operation and refuses recovery; a
// composed one names exactly its own consuming operation, and the
// confirmation and step-up operations differ by schema alone.
func TestMFAOTPConsumerRecoverersNameTheirOperation(t *testing.T) {
	for name, r := range map[string]interface {
		UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation
		RecoverUserAnonymizeOTPConsumer(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, identity.CommandID, kernel.UserAnonymizeConsumerSelection, kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error)
	}{
		"confirmation":       (*OTPEnrollmentConfirmationService)(nil),
		"step-up":            (*OTPActiveStepUpService)(nil),
		"empty confirmation": &OTPEnrollmentConfirmationService{},
		"empty step-up":      &OTPActiveStepUpService{},
	} {
		if ops := r.UserAnonymizeOTPConsumerOperations(); len(ops) != 0 {
			t.Fatal("an uncomposed consumer named an operation", name, ops)
		}
		var invalid identity.InvalidInputError
		if _, err := r.RecoverUserAnonymizeOTPConsumer(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, "", kernel.UserAnonymizeConsumerSelection{}, nil); !errors.As(err, &invalid) {
			t.Fatal("an uncomposed consumer ran recovery", name, err)
		}
	}
	confirm, stepUp := otpConfirmationOperation(), otpActiveOperation(true)
	if confirm.SchemaID == stepUp.SchemaID {
		t.Fatal("the confirmation and step-up share a schema")
	}
	confirm.SchemaID, stepUp.SchemaID = "", ""
	if confirm != stepUp {
		t.Fatal("the confirmation and step-up differ by more than their schema")
	}
}
