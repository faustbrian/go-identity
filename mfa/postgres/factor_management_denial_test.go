package mfapostgres

import (
	"errors"
	"fmt"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
)

// Only a stable signed-proof rejection is a definite factor proof denial;
// validator outages, configuration faults and private errors are not.
func TestFactorProofDenialSeparatesRejectionFromOutage(t *testing.T) {
	for _, err := range []error{auth.ErrInvalidProof, auth.ErrExpiredProof, auth.ErrProofAudienceMismatch, auth.ErrProofPurposeMismatch, fmt.Errorf("validator: %w", auth.ErrExpiredProof)} {
		if !factorProofDenial(err) {
			t.Fatal("proof rejection was not a denial", err)
		}
	}
	for _, err := range []error{auth.ErrAuthenticationUnavailable, auth.ErrInvalidConfiguration, auth.ErrCredentialsInvalid, errors.New("private diagnostic")} {
		if factorProofDenial(err) {
			t.Fatal("validator failure became a proof denial", err)
		}
	}
}
