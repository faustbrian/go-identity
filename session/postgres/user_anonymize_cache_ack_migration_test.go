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

func TestUserAnonymizeCacheAcknowledgementMigration(t *testing.T) {
	source := UserAnonymizeCacheAcknowledgementMigrationSource{Schema: "session_store", Version: 151}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("load the independent cache acknowledgement history", err)
	}
	step := history[0]
	if step.Version() != 151 || step.Name() != "identity_session_user_anonymize_cache_acknowledgements" || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("cache acknowledgement must remain transactional and forward-only")
	}
	for _, required := range []string{
		"SET LOCAL lock_timeout='5s';",
		`CREATE TABLE "session_store".user_anonymize_cache_acknowledgements`,
		"CHECK(consumer_id='identity/session/valkey')",
		"projection_digest<>decode(repeat('00',32),'hex')",
		"progress_revision bigint NOT NULL CHECK(progress_revision>0)",
		"occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at))",
		"key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295)",
		"acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024)",
		"PRIMARY KEY(tenant_id,cascade_id,generation)",
		`REFERENCES "session_store".user_anonymize_cache_progress(tenant_id,cascade_id,generation)`,
		"LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog",
		"IF TG_OP<>'INSERT' THEN",
		"NEW.consumer_id,NEW.projection_digest,NEW.progress_revision",
		"AND p.exhausted FOR SHARE OF p",
		`BEFORE INSERT OR UPDATE OR DELETE ON "session_store".user_anonymize_cache_acknowledgements`,
	} {
		if !strings.Contains(step.UpSQL(), required) {
			t.Error("cache acknowledgement migration lost its exact immutable evidence contract:", required)
		}
	}
	if strings.Contains(step.UpSQL(), "@schema@") || strings.Contains(step.UpSQL(), "ALTER TABLE") ||
		strings.Contains(step.UpSQL(), "CREATE INDEX") || strings.Count(step.UpSQL(), "CREATE TABLE ") != 1 {
		t.Fatal("cache acknowledgement must add only its new table, without rewriting existing histories")
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 1 || again[0] != step {
		t.Fatal("reloading changed the allocated immutable migration", err)
	}
	history[0] = migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || len(reloaded) != 1 || reloaded[0] != step {
		t.Fatal("migration aliases caller-owned history", err)
	}
}

func TestUserAnonymizeCacheAcknowledgementMigrationRejectsInvalidInput(t *testing.T) {
	for name, source := range map[string]UserAnonymizeCacheAcknowledgementMigrationSource{
		"zero":              {},
		"missing schema":    {Version: 151},
		"reserved schema":   {Schema: "identity", Version: 151},
		"qualified schema":  {Schema: "session.store", Version: 151},
		"zero version":      {Schema: "session_store"},
		"oversized version": {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || history != nil {
				t.Fatal("invalid cache acknowledgement migration input produced history", err)
			}
		})
	}
	source := UserAnonymizeCacheAcknowledgementMigrationSource{Schema: "session_store", Version: 151}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled migration returned history or lost cancellation", err)
	}
}
