package passwordpostgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestEmailOTPResetMigrationPreservesCanonicalMaterialPurposes(t *testing.T) {
	steps, err := (EmailOTPPasswordResetMigrationSource{Version: 41}).Load(context.Background())
	if err != nil || len(steps) != 2 || steps[0].Version() != 41 || steps[1].Version() != 42 {
		t.Fatal("selected canonical material suffix missing", err)
	}
	for _, purpose := range []string{"identity.password.change", "identity.password.reset-complete", "identity.phone.password-reset-complete", "identity.admin.user-password-set", "identity.otp.password-reset"} {
		if !strings.Contains(steps[0].UpSQL(), purpose) {
			t.Fatal("existing canonical purpose lost", purpose)
		}
	}
	if !strings.Contains(steps[0].UpSQL(), "NOT VALID") || strings.Contains(steps[0].UpSQL(), "VALIDATE CONSTRAINT") || !strings.Contains(steps[1].UpSQL(), "VALIDATE CONSTRAINT replacements_purpose_check") {
		t.Fatal("expansion and validation must be separate")
	}
}

func TestEmailOTPResetMigrationRejectsInvalidAllocationAndCancellation(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64)} {
		if steps, err := (EmailOTPPasswordResetMigrationSource{Version: version}).Load(context.Background()); err == nil || len(steps) != 0 {
			t.Fatal("invalid selected suffix returned partial history")
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if steps, err := (EmailOTPPasswordResetMigrationSource{Version: 41}).Load(ctx); !errors.Is(err, context.Canceled) || len(steps) != 0 {
		t.Fatal("canceled migration returned partial history")
	}
}
