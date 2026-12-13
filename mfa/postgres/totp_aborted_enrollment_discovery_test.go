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

func TestListAbortedEnrollmentOutputCandidatesGuards(t *testing.T) {
	valid := &TOTPEnrollmentService{state: func() *totpEnrollmentState {
		return &totpEnrollmentState{method: "totp", crypto: &envelope.Service{}, config: TOTPEnrollmentConfig{MaximumDuration: time.Second}}
	}}
	wrongMethod := &TOTPEnrollmentService{state: func() *totpEnrollmentState {
		return &totpEnrollmentState{method: "otp", crypto: &envelope.Service{}, config: TOTPEnrollmentConfig{MaximumDuration: time.Second}}
	}}
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, test := range []struct {
		name  string
		ctx   context.Context
		owner *TOTPEnrollmentService
	}{
		{"missing owner", bounded, nil},
		{"missing state", bounded, &TOTPEnrollmentService{}},
		{"unbounded call", context.Background(), valid},
		{"different native method", bounded, wrongMethod},
	} {
		t.Run(test.name, func(t *testing.T) {
			out, err := test.owner.ListAbortedEnrollmentOutputCandidates(test.ctx, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "", 1)
			if len(out.Originals) != 0 || out.NextAfter != "" || out.More || out.Held || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("an absent, unbounded, or incompatible owner reached discovery", err)
			}
		})
	}
	caller, stop := context.WithCancel(bounded)
	stop()
	out, err := valid.ListAbortedEnrollmentOutputCandidates(caller, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "", 1)
	if len(out.Originals) != 0 || out.NextAfter != "" || out.More || out.Held || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled caller reached discovery", err)
	}
}
