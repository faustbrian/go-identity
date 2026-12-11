package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizePasswordResetRequestOutputMigrationRejectsInvalidConfiguration(t *testing.T) {
	for _, source := range []UserAnonymizePasswordResetRequestOutputMigrationSource{
		{},
		{Version: 10},
		{Version: 10, ValidationVersion: 10},
		{Version: 10, ValidationVersion: 9},
		{Version: 10, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if steps, err := source.Load(t.Context()); err == nil || steps != nil {
			t.Fatal("invalid versions exposed reset-request disposition history", err)
		}
	}
	source := UserAnonymizePasswordResetRequestOutputMigrationSource{Version: 10, ValidationVersion: 11}
	if steps, err := source.Load(nil); err == nil || steps != nil {
		t.Fatal("nil context exposed reset-request disposition history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := source.Load(ctx); !errors.Is(err, context.Canceled) || steps != nil {
		t.Fatal("cancelled migration source exposed history", err)
	}
}

func TestUserAnonymizePasswordResetRequestOutputMigrationKeepsForwardPhasesStable(t *testing.T) {
	source := UserAnonymizePasswordResetRequestOutputMigrationSource{Version: 27, ValidationVersion: 28}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != 2 {
		t.Fatal("reset-request output requires separate expansion and validation", err)
	}
	if steps[0].Version() != 27 || steps[1].Version() != 28 ||
		steps[0].Name() != "identity_password_reset_request_output_disposition" ||
		steps[1].Name() != "identity_password_reset_request_output_disposition_validate" {
		t.Fatal("reset-request output phases lost their ordered identities")
	}
	for _, step := range steps {
		if step.DownSQL() != "" {
			t.Fatal("retained reset-request output disposition must not have destructive down SQL")
		}
	}
	repeated, err := source.Load(t.Context())
	if err != nil || !slices.Equal(steps, repeated) {
		t.Fatal("loading reset-request output history changed its installed bytes", err)
	}
}
