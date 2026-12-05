package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeSSORecoveryDispositionMigrationOwnsAtomicForwardSuffix(t *testing.T) {
	source := UserAnonymizeSSORecoveryDispositionMigrationSource{Schema: "session_store", Version: 171, ValidationVersion: 172}
	var selected migrations.Source = source
	history, err := selected.Load(t.Context())
	if err != nil || len(history) != 2 {
		t.Fatal("recovery disposition requires separate expand and validation steps", err)
	}
	wantSQL := []string{
		`SET LOCAL lock_timeout = '2s';
ALTER TABLE "session_store".sso_recovery_sessions
 ADD COLUMN disposal_cascade_id text COLLATE "C",
 ADD COLUMN disposal_generation numeric,
 ADD COLUMN disposal_record_sha256 bytea,
 ADD CONSTRAINT sso_recovery_sessions_record_disposition CHECK (
  (record IS NOT NULL AND origin IS NOT NULL
   AND disposal_cascade_id IS NULL AND disposal_generation IS NULL AND disposal_record_sha256 IS NULL)
  OR
  (record IS NULL AND origin IS NULL
   AND disposal_cascade_id IS NOT NULL AND disposal_cascade_id ~ '^[A-Za-z0-9_-]{22}$'
   AND disposal_generation IS NOT NULL AND disposal_generation>=1
   AND disposal_generation<=18446744073709551615 AND scale(disposal_generation)=0
   AND disposal_record_sha256 IS NOT NULL AND octet_length(disposal_record_sha256)=32
   AND disposal_record_sha256<>decode(repeat('00',32),'hex'))
 ) NOT VALID,
 ALTER COLUMN record DROP NOT NULL,
 ALTER COLUMN origin DROP NOT NULL;`,
		`SET LOCAL lock_timeout = '2s';
ALTER TABLE "session_store".sso_recovery_sessions VALIDATE CONSTRAINT sso_recovery_sessions_record_disposition;`,
	}
	for i, wantName := range []string{"identity_session_sso_recovery_sessions_disposition", "identity_session_sso_recovery_sessions_disposition_validate"} {
		step := history[i]
		if step.Version() != []migrations.Version{171, 172}[i] || step.Name() != wantName || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || step.UpSQL() != wantSQL[i] {
			t.Fatal("disposition changed permanent identity, atomic bounded DDL or forward-only contract", i, step.UpSQL())
		}
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 2 || again[0] != history[0] || again[1] != history[1] {
		t.Fatal("disposition suffix is not immutable", err)
	}
	history[0] = migrations.Migration{}
	history[1] = migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || len(reloaded) != 2 || reloaded[0] != again[0] || reloaded[1] != again[1] {
		t.Fatal("disposition suffix aliases caller-owned history", err)
	}
}

func TestUserAnonymizeSSORecoveryDispositionMigrationRejectsInvalidAllocation(t *testing.T) {
	for name, source := range map[string]UserAnonymizeSSORecoveryDispositionMigrationSource{
		"zero":               {},
		"missing schema":     {Version: 171, ValidationVersion: 172},
		"public schema":      {Schema: "public", Version: 171, ValidationVersion: 172},
		"identity schema":    {Schema: "identity", Version: 171, ValidationVersion: 172},
		"catalog schema":     {Schema: "information_schema", Version: 171, ValidationVersion: 172},
		"reserved schema":    {Schema: "pg_sessions", Version: 171, ValidationVersion: 172},
		"qualified schema":   {Schema: "session.store", Version: 171, ValidationVersion: 172},
		"uppercase schema":   {Schema: "SessionStore", Version: 171, ValidationVersion: 172},
		"numeric schema":     {Schema: "1sessions", Version: 171, ValidationVersion: 172},
		"injected schema":    {Schema: `sessions";DROP SCHEMA identity;--`, Version: 171, ValidationVersion: 172},
		"long schema":        {Schema: strings.Repeat("s", 64), Version: 171, ValidationVersion: 172},
		"zero version":       {Schema: "session_store", ValidationVersion: 172},
		"zero validation":    {Schema: "session_store", Version: 171},
		"same version":       {Schema: "session_store", Version: 171, ValidationVersion: 171},
		"reversed versions":  {Schema: "session_store", Version: 172, ValidationVersion: 171},
		"oversized version":  {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1, ValidationVersion: migrations.Version(math.MaxInt64) + 2},
		"oversized validate": {Schema: "session_store", Version: 171, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "session_user_anonymize_sso_recovery_disposition_migration" || history != nil {
				t.Fatal("invalid allocation produced history or lost error classification", err)
			}
			if err.Error() != (identity.InvalidInputError{}).Error() {
				t.Fatal("invalid allocation leaked through the redacted error")
			}
		})
	}
	for _, source := range []UserAnonymizeSSORecoveryDispositionMigrationSource{
		{Schema: "s", Version: 1, ValidationVersion: 2},
		{Schema: strings.Repeat("s", 63), Version: migrations.Version(math.MaxInt64) - 1, ValidationVersion: migrations.Version(math.MaxInt64)},
	} {
		if history, err := source.Load(t.Context()); err != nil || len(history) != 2 || history[0].Version() != source.Version || history[1].Version() != source.ValidationVersion {
			t.Fatal("valid schema/version boundary rejected", err)
		}
	}
	source := UserAnonymizeSSORecoveryDispositionMigrationSource{Schema: "session_store", Version: 171, ValidationVersion: 172}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context admitted")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	deadline, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	for _, ctx := range []context.Context{cancelled, deadline} {
		if history, err := source.Load(ctx); !errors.Is(err, ctx.Err()) || history != nil {
			t.Fatal("cancelled or expired context produced history or lost its cause", err)
		}
	}
}
