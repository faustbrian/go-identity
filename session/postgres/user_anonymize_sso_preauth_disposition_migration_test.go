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

func TestUserAnonymizeSSOPreAuthDispositionMigrationOwnsAtomicForwardSuffix(t *testing.T) {
	source := UserAnonymizeSSOPreAuthDispositionMigrationSource{Schema: "session_store", Version: 181, ValidationVersion: 182}
	var selected migrations.Source = source
	history, err := selected.Load(t.Context())
	if err != nil || len(history) != 2 {
		t.Fatal("pre-auth disposition requires separate expand and validation steps", err)
	}
	wantSQL := []string{
		`SET LOCAL lock_timeout = '2s';
ALTER TABLE "session_store".preauth_transactions
 ADD COLUMN disposal_cascade_id text COLLATE "C",
 ADD COLUMN disposal_generation numeric,
 ADD COLUMN disposal_record_sha256 bytea,
 ADD COLUMN disposal_profile_sha256 bytea,
 ADD CONSTRAINT preauth_transactions_record_disposition CHECK (
  (record IS NOT NULL
   AND disposal_cascade_id IS NULL AND disposal_generation IS NULL
   AND disposal_record_sha256 IS NULL AND disposal_profile_sha256 IS NULL)
  OR
  (record IS NULL AND state IN('issued','consumed')
   AND disposal_cascade_id IS NOT NULL AND disposal_cascade_id ~ '^[A-Za-z0-9_-]{22}$'
   AND disposal_generation IS NOT NULL AND disposal_generation>=1
   AND disposal_generation<=18446744073709551615 AND scale(disposal_generation)=0
   AND disposal_record_sha256 IS NOT NULL AND octet_length(disposal_record_sha256)=32
   AND disposal_record_sha256<>decode(repeat('00',32),'hex')
   AND disposal_profile_sha256 IS NOT NULL AND octet_length(disposal_profile_sha256)=32
   AND disposal_profile_sha256<>decode(repeat('00',32),'hex'))
 ) NOT VALID,
 ALTER COLUMN record DROP NOT NULL;`,
		`SET LOCAL lock_timeout = '2s';
ALTER TABLE "session_store".preauth_transactions VALIDATE CONSTRAINT preauth_transactions_record_disposition;`,
	}
	for i, wantName := range []string{"identity_session_sso_preauth_transactions_disposition", "identity_session_sso_preauth_transactions_disposition_validate"} {
		step := history[i]
		if step.Version() != []migrations.Version{181, 182}[i] || step.Name() != wantName || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || step.UpSQL() != wantSQL[i] {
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

func TestUserAnonymizeSSOPreAuthDispositionMigrationRejectsInvalidAllocation(t *testing.T) {
	for name, source := range map[string]UserAnonymizeSSOPreAuthDispositionMigrationSource{
		"zero":               {},
		"missing schema":     {Version: 181, ValidationVersion: 182},
		"public schema":      {Schema: "public", Version: 181, ValidationVersion: 182},
		"identity schema":    {Schema: "identity", Version: 181, ValidationVersion: 182},
		"catalog schema":     {Schema: "information_schema", Version: 181, ValidationVersion: 182},
		"reserved schema":    {Schema: "pg_sessions", Version: 181, ValidationVersion: 182},
		"qualified schema":   {Schema: "session.store", Version: 181, ValidationVersion: 182},
		"uppercase schema":   {Schema: "SessionStore", Version: 181, ValidationVersion: 182},
		"numeric schema":     {Schema: "1sessions", Version: 181, ValidationVersion: 182},
		"injected schema":    {Schema: `sessions";DROP SCHEMA identity;--`, Version: 181, ValidationVersion: 182},
		"long schema":        {Schema: strings.Repeat("s", 64), Version: 181, ValidationVersion: 182},
		"zero version":       {Schema: "session_store", ValidationVersion: 182},
		"zero validation":    {Schema: "session_store", Version: 181},
		"same version":       {Schema: "session_store", Version: 181, ValidationVersion: 181},
		"reversed versions":  {Schema: "session_store", Version: 182, ValidationVersion: 181},
		"oversized version":  {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1, ValidationVersion: migrations.Version(math.MaxInt64) + 2},
		"oversized validate": {Schema: "session_store", Version: 181, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "session_user_anonymize_sso_preauth_disposition_migration" || history != nil {
				t.Fatal("invalid allocation produced history or lost error classification", err)
			}
			if err.Error() != (identity.InvalidInputError{}).Error() {
				t.Fatal("invalid allocation leaked through the redacted error")
			}
		})
	}
	for _, source := range []UserAnonymizeSSOPreAuthDispositionMigrationSource{
		{Schema: "s", Version: 1, ValidationVersion: 2},
		{Schema: strings.Repeat("s", 63), Version: migrations.Version(math.MaxInt64) - 1, ValidationVersion: migrations.Version(math.MaxInt64)},
	} {
		if history, err := source.Load(t.Context()); err != nil || len(history) != 2 || history[0].Version() != source.Version || history[1].Version() != source.ValidationVersion {
			t.Fatal("valid schema/version boundary rejected", err)
		}
	}
	source := UserAnonymizeSSOPreAuthDispositionMigrationSource{Schema: "session_store", Version: 181, ValidationVersion: 182}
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
