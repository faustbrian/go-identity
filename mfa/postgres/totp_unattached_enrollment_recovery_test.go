package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

func TestRecoverUnattachedEnrollmentRequiresBoundedNativeOwner(t *testing.T) {
	owner := func(method string) *TOTPEnrollmentService {
		return &TOTPEnrollmentService{state: func() *totpEnrollmentState {
			return &totpEnrollmentState{method: method, crypto: &envelope.Service{}, config: TOTPEnrollmentConfig{MaximumDuration: time.Second}}
		}}
	}
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, test := range []struct {
		name  string
		ctx   context.Context
		owner *TOTPEnrollmentService
	}{
		{"missing owner", bounded, nil},
		{"missing state", bounded, &TOTPEnrollmentService{}},
		{"unbounded call", context.Background(), owner("totp")},
		{"other enrollment method", bounded, owner("otp")},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := test.owner.RecoverUnattachedEnrollment(test.ctx, nil, kernel.UserAnonymizeCascadeScope{}, "", kernel.UserAnonymizeConsumerSelection{})
			if result.Held || result.Receipt.Outcome != identity.CommitOutcomeInvalid || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("an absent, unbounded, or incompatible owner reached recovery", err)
			}
		})
	}
	cancel()
	result, err := owner("totp").RecoverUnattachedEnrollment(bounded, nil, kernel.UserAnonymizeCascadeScope{}, "", kernel.UserAnonymizeConsumerSelection{})
	if result.Held || result.Receipt.Outcome != identity.CommitOutcomeInvalid || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled caller reached recovery", err)
	}
}
