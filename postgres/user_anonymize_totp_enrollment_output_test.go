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

func TestUserAnonymizeTOTPEnrollmentOutputRequiresBoundedOriginal(t *testing.T) {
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
		got, err := StageUserAnonymizeTOTPEnrollmentOutputErasure(test.ctx, nil, UserAnonymizeCascadeScope{}, test.original, UserAnonymizeTOTPEnrollmentOutputSelection{})
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if !ok || invalid.Field != "user_anonymize_totp_enrollment_output" || got != (UserAnonymizeTOTPEnrollmentOutputResult{}) {
			t.Fatal("an unbounded or ambiguous request accessed the borrowing transaction", err)
		}
	}
	cancel()
	got, err := StageUserAnonymizeTOTPEnrollmentOutputErasure(bounded, nil, UserAnonymizeCascadeScope{}, original, UserAnonymizeTOTPEnrollmentOutputSelection{})
	if !errors.Is(err, context.Canceled) || got != (UserAnonymizeTOTPEnrollmentOutputResult{}) {
		t.Fatal("cancellation did not precede storage", err)
	}
}

func TestUserAnonymizeTOTPEnrollmentOutputMigrationRejectsInvalidAllocation(t *testing.T) {
	for _, source := range []UserAnonymizeTOTPEnrollmentOutputMigrationSource{
		{}, {Version: 4, ValidationVersion: 4}, {Version: 4, ValidationVersion: 3},
		{Version: 4, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid migration allocation returned history")
		}
	}
	source := UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 4, ValidationVersion: 5}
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
