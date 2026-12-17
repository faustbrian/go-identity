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

func TestUserAnonymizeOTPEnrollmentConfirmationOutputRequiresBoundedOriginal(t *testing.T) {
	original, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, test := range []struct {
		ctx      context.Context
		original identity.CommandID
	}{
		{nil, original}, {context.WithoutCancel(t.Context()), original}, {bounded, "invalid"},
	} {
		got, err := StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure(test.ctx, nil, UserAnonymizeCascadeScope{}, test.original, UserAnonymizeOTPEnrollmentConfirmationOutputSelection{})
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if !ok || invalid.Field != "user_anonymize_otp_enrollment_confirmation_output" || got != (UserAnonymizeOTPEnrollmentConfirmationOutputResult{}) {
			t.Fatal("an unbounded or ambiguous request accessed the borrowing transaction", err)
		}
	}
	cancel()
	got, err := StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure(bounded, nil, UserAnonymizeCascadeScope{}, original, UserAnonymizeOTPEnrollmentConfirmationOutputSelection{})
	if !errors.Is(err, context.Canceled) || got != (UserAnonymizeOTPEnrollmentConfirmationOutputResult{}) {
		t.Fatal("cancellation did not precede storage", err)
	}
}

func TestUserAnonymizeOTPEnrollmentConfirmationOutputMigrationRejectsInvalidAllocation(t *testing.T) {
	for _, source := range []UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource{
		{}, {Version: 4, ValidationVersion: 4}, {Version: 4, ValidationVersion: 3},
		{Version: 4, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid migration allocation returned history")
		}
	}
	source := UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource{Version: 4, ValidationVersion: 5}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("canceled migration returned history", err)
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != 4 || history[1].Version() != 5 {
		t.Fatal("missing separate expansion and validation", err)
	}
	for _, step := range history {
		if step.DownSQL() != "" {
			t.Fatal("irreversible output disposition gained destructive down history")
		}
	}
}
