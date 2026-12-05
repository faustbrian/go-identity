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

func TestUserAnonymizeCacheTargetMigrationOwnsOneConcurrentForwardIndex(t *testing.T) {
	source := UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 190}
	var selected migrations.Source = source
	history, err := selected.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("cache targets require one forward migration", err)
	}
	step := history[0]
	if step.Version() != 190 || step.Name() != "identity_session_issuances_subject_order" || step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" {
		t.Fatal("cache target index changed its identity or online forward-only contract")
	}
	if step.UpSQL() != `CREATE INDEX CONCURRENTLY session_issuances_subject_order ON "session_store".session_issuances(tenant_id,user_id,session_id);` {
		t.Fatal("cache target index changed its exact ordered original-session keys")
	}
	history[0] = migrations.Migration{}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 1 || again[0] != step {
		t.Fatal("migration history aliases caller memory or is unstable", err)
	}
}

func TestUserAnonymizeCacheTargetMigrationRejectsInvalidInput(t *testing.T) {
	for _, source := range []UserAnonymizeCacheTargetMigrationSource{
		{}, {Version: 190}, {Schema: "public", Version: 190}, {Schema: "identity", Version: 190},
		{Schema: "pg_sessions", Version: 190}, {Schema: "session.store", Version: 190},
		{Schema: "SessionStore", Version: 190}, {Schema: strings.Repeat("s", 64), Version: 190},
		{Schema: "session_store"}, {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid cache target migration produced history", err)
		} else if _, ok := errors.AsType[identity.InvalidInputError](err); !ok {
			t.Fatal("invalid migration lost typed error", err)
		}
	}
	source := UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 190}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context produced migration history")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	for _, ctx := range []context.Context{cancelled, expired} {
		if history, err := source.Load(ctx); !errors.Is(err, ctx.Err()) || history != nil {
			t.Fatal("migration lost cancellation", err)
		}
	}
}
