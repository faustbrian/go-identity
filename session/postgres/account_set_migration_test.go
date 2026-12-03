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

func TestAccountSetMigrationOwnsOneAtomicForwardSuffix(t *testing.T) {
	source := AccountSetMigrationSource{Schema: "session_store", Version: 138}
	var selected migrations.Source = source
	history, err := selected.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("account sets require one optional forward suffix", err)
	}
	step := history[0]
	if step.Version() != 138 || step.Name() != "identity_session_account_sets" || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("account-set suffix changed its permanent identity, atomicity or forward-only contract")
	}
	if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout = '5s';\nCREATE TABLE ") {
		t.Fatal("account-set install does not bound its local lock wait")
	}
	if strings.Contains(step.UpSQL(), "@schema@") {
		t.Fatal("account-set SQL retained an unresolved schema template")
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 1 || again[0] != step {
		t.Fatal("account-set SQL or checksum changed between loads", err)
	}
	history[0] = migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || len(reloaded) != 1 || reloaded[0] != step {
		t.Fatal("account-set migration history aliases caller-owned storage", err)
	}
}

func TestAccountSetMigrationRejectsInvalidAllocationAndPreservesCancellation(t *testing.T) {
	for name, source := range map[string]AccountSetMigrationSource{
		"zero":              {},
		"missing schema":    {Version: 138},
		"public schema":     {Schema: "public", Version: 138},
		"identity schema":   {Schema: "identity", Version: 138},
		"catalog schema":    {Schema: "information_schema", Version: 138},
		"reserved schema":   {Schema: "pg_sessions", Version: 138},
		"uppercase schema":  {Schema: "SessionStore", Version: 138},
		"qualified schema":  {Schema: "session.store", Version: 138},
		"numeric schema":    {Schema: "1sessions", Version: 138},
		"long schema":       {Schema: strings.Repeat("s", 64), Version: 138},
		"zero version":      {Schema: "session_store"},
		"oversized version": {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1},
		"maximum unsigned":  {Schema: "session_store", Version: ^migrations.Version(0)},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := source.Load(t.Context())
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != "session_account_set_migration" || out != nil {
				t.Fatal("invalid account-set allocation admitted or misclassified", err)
			}
		})
	}
	for _, source := range []AccountSetMigrationSource{{Schema: "s", Version: 1}, {Schema: strings.Repeat("s", 63), Version: migrations.Version(math.MaxInt64)}} {
		if out, err := source.Load(t.Context()); err != nil || len(out) != 1 || out[0].Version() != source.Version {
			t.Fatal("valid schema/version boundary rejected", err)
		}
	}
	source := AccountSetMigrationSource{Schema: "session_store", Version: 138}
	if out, err := source.Load(nil); err == nil || out != nil {
		t.Fatal("nil context admitted")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	deadline, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	for _, ctx := range []context.Context{cancelled, deadline} {
		if out, err := source.Load(ctx); !errors.Is(err, ctx.Err()) || out != nil {
			t.Fatal("context cancellation/deadline lost", err)
		}
	}
}
