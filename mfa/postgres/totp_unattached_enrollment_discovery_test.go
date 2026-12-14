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

func TestListUnattachedEnrollmentOutputCandidatesGuards(t *testing.T) {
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
		{"empty state", bounded, &TOTPEnrollmentService{state: func() *totpEnrollmentState { return nil }}},
		{"missing context", nil, owner("totp")},
		{"unbounded call", context.Background(), owner("totp")},
		{"different native method", bounded, owner("otp")},
	} {
		t.Run(test.name, func(t *testing.T) {
			out, err := test.owner.ListUnattachedEnrollmentOutputCandidates(test.ctx, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "", 1)
			_, invalid := errors.AsType[identity.InvalidInputError](err)
			if len(out.Originals) != 0 || out.NextAfter != "" || out.More || out.Held || !invalid {
				t.Fatal("an absent, unbounded, or incompatible owner reached discovery", err)
			}
		})
	}
	caller, stop := context.WithCancel(bounded)
	stop()
	out, err := owner("totp").ListUnattachedEnrollmentOutputCandidates(caller, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "", 1)
	if len(out.Originals) != 0 || out.NextAfter != "" || out.More || out.Held || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled caller reached discovery", err)
	}
}
