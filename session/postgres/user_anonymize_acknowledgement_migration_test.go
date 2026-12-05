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

func TestUserAnonymizeSessionAcknowledgementMigration(t *testing.T) {
	source := UserAnonymizeSessionAcknowledgementMigrationSource{Schema: "session_store", Version: 150}
	var selected migrations.Source = source
	history, err := selected.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("load the independent session anonymization acknowledgement migration", err)
	}
	step := history[0]
	if step.Version() != 150 || step.Name() != "identity_session_user_anonymize_acknowledgements" ||
		step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("migration must retain its allocated identity and transactional forward-only contract")
	}
	for _, required := range []string{
		"SET LOCAL lock_timeout = '5s';",
		`CREATE TABLE "session_store".user_anonymize_acknowledgements`,
		"tenant_id identity.directory_id NOT NULL",
		`cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$')`,
		"generation identity.version NOT NULL",
		`consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/session'`,
		"CHECK(consumer_id='identity/session')",
		"occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at))",
		"key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295)",
		"acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024)",
		"PRIMARY KEY(tenant_id,cascade_id,generation)",
		"FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)",
		`CREATE FUNCTION "session_store".keep_user_anonymize_acknowledgement() RETURNS trigger`,
		"LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog",
		"USING ERRCODE='23514', CONSTRAINT='user_anonymize_acknowledgement_guard'",
		"BEFORE UPDATE OR DELETE ON \"session_store\".user_anonymize_acknowledgements FOR EACH ROW",
		`EXECUTE FUNCTION "session_store".keep_user_anonymize_acknowledgement()`,
	} {
		if !strings.Contains(step.UpSQL(), required) {
			t.Error("migration lost its generation-bound acknowledgement invariant:", required)
		}
	}
	for _, unrelated := range []string{
		"@schema@", "user_id", "organization_id", "provider_id", "command_id", "identity.commands",
		"CREATE SCHEMA", "CREATE DOMAIN", "CREATE INDEX", "SECURITY DEFINER", "CASCADE",
	} {
		if strings.Contains(step.UpSQL(), unrelated) {
			t.Error("acknowledgement migration acquired unrelated storage or authority:", unrelated)
		}
	}
	if strings.Count(step.UpSQL(), "CREATE TABLE ") != 1 || strings.Count(step.UpSQL(), "CREATE FUNCTION ") != 1 ||
		strings.Count(step.UpSQL(), "CREATE TRIGGER ") != 1 || strings.Count(step.UpSQL(), "RAISE EXCEPTION ") != 1 {
		t.Fatal("migration must allocate only the session acknowledgement table and its immutable-row guard")
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 1 || again[0] != step {
		t.Fatal("loading changed the immutable acknowledgement history", err)
	}
	history[0] = migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || len(reloaded) != 1 || reloaded[0] != step {
		t.Fatal("acknowledgement history aliases caller-owned storage", err)
	}
}

func TestUserAnonymizeSessionAcknowledgementMigrationRejectsInvalidInput(t *testing.T) {
	for name, source := range map[string]UserAnonymizeSessionAcknowledgementMigrationSource{
		"zero":              {},
		"missing schema":    {Version: 150},
		"public schema":     {Schema: "public", Version: 150},
		"identity schema":   {Schema: "identity", Version: 150},
		"reserved schema":   {Schema: "pg_sessions", Version: 150},
		"qualified schema":  {Schema: "session.store", Version: 150},
		"uppercase schema":  {Schema: "SessionStore", Version: 150},
		"numeric schema":    {Schema: "1sessions", Version: 150},
		"long schema":       {Schema: strings.Repeat("s", 64), Version: 150},
		"zero version":      {Schema: "session_store"},
		"oversized version": {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "session_user_anonymize_acknowledgement_migration" || history != nil {
				t.Fatal("invalid schema or version produced history or lost its error classification", err)
			}
		})
	}
	for _, source := range []UserAnonymizeSessionAcknowledgementMigrationSource{
		{Schema: "s", Version: 1},
		{Schema: strings.Repeat("s", 63), Version: migrations.Version(math.MaxInt64)},
	} {
		if history, err := source.Load(t.Context()); err != nil || len(history) != 1 || history[0].Version() != source.Version {
			t.Fatal("valid schema/version boundary rejected", err)
		}
	}
	source := UserAnonymizeSessionAcknowledgementMigrationSource{Schema: "session_store", Version: 150}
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
