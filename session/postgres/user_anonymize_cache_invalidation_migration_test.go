package postgres

import (
	"context"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeCacheInvalidationMigrationBindsExactForwardProgress(t *testing.T) {
	source := UserAnonymizeCacheInvalidationMigrationSource{Schema: "session_store", Version: 191}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("expected one forward progress migration", err)
	}
	step := history[0]
	if step.Version() != 191 || step.Name() != "identity_session_user_anonymize_cache_progress" || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("cache progress history is not immutable and forward-only")
	}
	sql := step.UpSQL()
	for _, fragment := range []string{
		`CREATE TABLE "session_store".user_anonymize_cache_progress`,
		`PRIMARY KEY(tenant_id,cascade_id,generation)`,
		`CHECK(consumer_id='identity/session/valkey')`,
		`REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)`,
		`projection_digest`, `COLLATE "C"`, `revision`, `confirmed_count`, `exhausted`,
		`BEFORE INSERT OR UPDATE OR DELETE`, `user_anonymize_cache_progress_guard`,
	} {
		if !strings.Contains(sql, fragment) {
			t.Fatalf("missing progress invariant %q", fragment)
		}
	}
	for _, forbidden := range []string{"UPDATE identity.", "DELETE FROM", "INSERT INTO", "user_anonymize_acknowledgements"} {
		if strings.Contains(sql, forbidden) {
			t.Fatal("progress migration rewrites history or manufactures acknowledgements")
		}
	}
	if _, err := source.Load(nil); err == nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Load(ctx); err != context.Canceled {
		t.Fatal("cancellation was lost", err)
	}
	for _, invalid := range []UserAnonymizeCacheInvalidationMigrationSource{{}, {Schema: "public", Version: 191}, {Schema: "session_store"}} {
		if _, err := invalid.Load(t.Context()); err == nil {
			t.Fatal("invalid progress migration admitted")
		}
	}
}
