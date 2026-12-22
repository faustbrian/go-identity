package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestEmailOTPResetSessionMigrationExpandsBeforeSeparateValidation(t *testing.T) {
	steps, err := (EmailOTPPasswordResetMigrationSource{Schema: "sessions", Version: 41}).Load(context.Background())
	if err != nil || len(steps) != 2 || steps[0].Version() != 41 || steps[1].Version() != 42 {
		t.Fatal("selected session effect must have separate forward expansion and validation", err)
	}
	for _, purpose := range []string{"identity.password.reset-complete", "identity.phone.password-reset-complete", "identity.otp.password-reset"} {
		if !strings.Contains(steps[0].UpSQL(), purpose) {
			t.Fatal("existing or selected purpose omitted", purpose)
		}
	}
	if !strings.Contains(steps[0].UpSQL(), "NOT VALID") || strings.Contains(steps[0].UpSQL(), "VALIDATE CONSTRAINT") || !strings.Contains(steps[0].UpSQL(), "lock_timeout") || !strings.Contains(steps[1].UpSQL(), "VALIDATE CONSTRAINT password_resets_purpose_check") || steps[0].DownSQL() != "" || steps[1].DownSQL() != "" {
		t.Fatal("selected suffix lost bounded expansion/validation or invented destructive downgrade")
	}
}

func TestEmailOTPResetSessionMigrationRejectsInvalidAllocationAndCancellation(t *testing.T) {
	for _, source := range []EmailOTPPasswordResetMigrationSource{
		{}, {Schema: "public", Version: 41}, {Schema: "sessions", Version: migrations.Version(math.MaxInt64)},
	} {
		if steps, err := source.Load(context.Background()); err == nil || steps != nil {
			t.Fatal("invalid selected migration allocation admitted")
		}
	}
	source := EmailOTPPasswordResetMigrationSource{Schema: "sessions", Version: 41}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if steps, err := source.Load(nil); err == nil || steps != nil {
		t.Fatal("nil selected migration context admitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if steps, err := source.Load(ctx); !errors.Is(err, context.Canceled) || steps != nil {
		t.Fatal("selected migration cancellation lost")
	}
}
