package postgres

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeOTPEnrollmentSendOutputRequiresBoundedOriginal(t *testing.T) {
	original, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, test := range []struct {
		name     string
		ctx      context.Context
		original identity.CommandID
	}{
		{"nil context", nil, original},
		{"unbounded context", context.WithoutCancel(t.Context()), original},
		{"invalid original", bounded, "invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := StageUserAnonymizeOTPEnrollmentSendOutputErasure(test.ctx, nil, UserAnonymizeCascadeScope{}, test.original, UserAnonymizeOTPEnrollmentSendOutputSelection{})
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "user_anonymize_otp_enrollment_send_output" || got != (UserAnonymizeOTPEnrollmentSendOutputResult{}) {
				t.Fatal("an unbounded or ambiguous request accessed transaction custody", err)
			}
		})
	}
	cancel()
	got, err := StageUserAnonymizeOTPEnrollmentSendOutputErasure(bounded, nil, UserAnonymizeCascadeScope{}, original, UserAnonymizeOTPEnrollmentSendOutputSelection{})
	if !errors.Is(err, context.Canceled) || got != (UserAnonymizeOTPEnrollmentSendOutputResult{}) {
		t.Fatal("cancellation did not precede storage", err)
	}
}

func TestUserAnonymizeOTPEnrollmentSendOutputMigrationAllocation(t *testing.T) {
	for _, source := range []UserAnonymizeOTPEnrollmentSendOutputMigrationSource{
		{}, {Version: 4, ValidationVersion: 4}, {Version: 4, ValidationVersion: 3},
		{Version: 4, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid allocation returned executable history")
		}
	}
	source := UserAnonymizeOTPEnrollmentSendOutputMigrationSource{Version: 4, ValidationVersion: 5}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("canceled allocation returned history", err)
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != 4 || history[1].Version() != 5 {
		t.Fatal("missing separate expansion and validation", err)
	}
	for _, step := range history {
		if step.DownSQL() != "" {
			t.Fatal("irreversible disposal gained destructive down history")
		}
	}
}
