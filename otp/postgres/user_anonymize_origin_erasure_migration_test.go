package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeOriginErasureMigrationRejectsUnsafeInput(t *testing.T) {
	for _, source := range []UserAnonymizeOriginErasureMigrationSource{
		{}, {Schema: "public", Version: 121}, {Schema: "otp_store;drop", Version: 121},
		{Schema: "otp_store"}, {Schema: "otp_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		history, err := source.Load(context.Background())
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || len(history) != 0 {
			t.Fatal("unsafe origin erasure installation accepted", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := (UserAnonymizeOriginErasureMigrationSource{Schema: "otp_store", Version: 121}).Load(ctx); !errors.Is(err, context.Canceled) || len(history) != 0 {
		t.Fatal("cancelled installation accepted", err)
	}
}

// The step bounds its locks, refuses unexpected prior guards, and admits
// only the origin-linked anonymization and the erasure DELETE.
func TestUserAnonymizeOriginErasureMigrationShape(t *testing.T) {
	history, err := (UserAnonymizeOriginErasureMigrationSource{Schema: "otp_store", Version: 121}).Load(context.Background())
	if err != nil || len(history) != 1 || history[0].Version() != 121 {
		t.Fatal("origin erasure migration must be one step", err)
	}
	sql := history[0].UpSQL()
	for _, want := range []string{
		"SET LOCAL lock_timeout='2s'",
		`LOCK TABLE "otp_store".challenges, "otp_store".user_anonymize_delivery_origins IN SHARE ROW EXCLUSIVE MODE`,
		"otp guards are not the expected definitions",
		`CREATE OR REPLACE FUNCTION "otp_store".guard_challenge()`,
		`CREATE OR REPLACE FUNCTION "otp_store".guard_delivery_origin()`,
		"o.challenge_id=NEW.challenge_id",
		"c.anonymized_at IS NOT NULL",
	} {
		if !strings.Contains(sql, want) {
			t.Fatal("origin erasure migration lacks", want)
		}
	}
	if strings.Contains(sql, "@schema@") {
		t.Fatal("unexpanded schema placeholder")
	}
	d, err := userAnonymizeOriginErasureGuards()
	if err != nil || d.newChallenge == d.challenge || d.newOrigin == d.origin ||
		!strings.Contains(d.newChallenge, "OTP anonymization transition conflict") || !strings.Contains(d.newOrigin, "OTP delivery origin is immutable") ||
		strings.Contains(d.newOrigin, "TG_OP='UPDATE'") {
		t.Fatal("replaced guards do not narrowly extend the expected ones", err)
	}
}
