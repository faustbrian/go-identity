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

func TestTransferMigrationOwnsOneAtomicForwardSuffix(t *testing.T) {
	source := TransferMigrationSource{Schema: "session_store", Version: 120}
	var selected migrations.Source = source
	history, err := selected.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("transfer links require one optional forward suffix", err)
	}
	step := history[0]
	if step.Version() != 120 || step.Name() != "identity_session_transfer_links" || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("transfer suffix changed its permanent identity, atomicity or forward-only contract")
	}
	if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout = '5s';\nCREATE TABLE ") {
		t.Fatal("foreign-key install does not bound its wait on the existing sessions table")
	}
	if strings.Contains(step.UpSQL(), "@schema@") {
		t.Fatal("transfer SQL retained an unresolved schema template")
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 1 || again[0] != step {
		t.Fatal("transfer SQL or checksum changed between loads", err)
	}
	history[0] = migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || len(reloaded) != 1 || reloaded[0] != step {
		t.Fatal("transfer migration history aliases caller-owned storage", err)
	}
}

func TestTransferMigrationRetainsExactScopedLinksAndCleanup(t *testing.T) {
	history, err := (TransferMigrationSource{Schema: "session_store", Version: 120}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal(err)
	}
	const expected = `SET LOCAL lock_timeout = '5s';
CREATE TABLE "session_store".session_transfer_links(
 tenant_id "session_store".scope_id NOT NULL,
 child_session_id "session_store".scope_id NOT NULL,
 source_session_id "session_store".scope_id NOT NULL,
 source_version "session_store".version NOT NULL,
 source_family_version "session_store".version NOT NULL,
 target_origin text COLLATE "C" NOT NULL CHECK(octet_length(target_origin)<=2048 AND target_origin ~ '^https://[!-~]+$'),
 target_audience text COLLATE "C" NOT NULL CHECK(target_audience ~ '^[!-~]{1,128}$'),
 delivery text COLLATE "C" NOT NULL CHECK(delivery='response'),
 PRIMARY KEY(tenant_id,child_session_id),
 FOREIGN KEY(tenant_id,child_session_id) REFERENCES "session_store".sessions(tenant_id,session_id) ON DELETE CASCADE,
 FOREIGN KEY(tenant_id,source_session_id) REFERENCES "session_store".sessions(tenant_id,session_id) ON DELETE CASCADE,
 CHECK(child_session_id<>source_session_id)
);
CREATE INDEX session_transfer_source_order ON "session_store".session_transfer_links(tenant_id,source_session_id);
`
	if history[0].UpSQL() != expected {
		t.Fatal("transfer schema lost its exact source/target binding, bounds, cascade cleanup or empty-table source index")
	}
	other, err := (TransferMigrationSource{Schema: "other_sessions", Version: 121}).Load(t.Context())
	if err != nil || len(other) != 1 || other[0].UpSQL() != strings.ReplaceAll(expected, `"session_store"`, `"other_sessions"`) {
		t.Fatal("selected shard schema did not own every table/domain/reference", err)
	}
}

func TestTransferMigrationRejectsInvalidAllocationAndPreservesCancellation(t *testing.T) {
	for name, source := range map[string]TransferMigrationSource{
		"zero":              {},
		"missing schema":    {Version: 120},
		"public schema":     {Schema: "public", Version: 120},
		"identity schema":   {Schema: "identity", Version: 120},
		"catalog schema":    {Schema: "information_schema", Version: 120},
		"reserved schema":   {Schema: "pg_sessions", Version: 120},
		"uppercase schema":  {Schema: "SessionStore", Version: 120},
		"qualified schema":  {Schema: "session.store", Version: 120},
		"numeric schema":    {Schema: "1sessions", Version: 120},
		"long schema":       {Schema: strings.Repeat("s", 64), Version: 120},
		"zero version":      {Schema: "session_store"},
		"oversized version": {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1},
		"maximum unsigned":  {Schema: "session_store", Version: ^migrations.Version(0)},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := source.Load(t.Context())
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != "session_transfer_migration" || out != nil {
				t.Fatal("invalid transfer allocation admitted or misclassified", err)
			}
		})
	}
	for _, source := range []TransferMigrationSource{{Schema: "s", Version: 1}, {Schema: strings.Repeat("s", 63), Version: migrations.Version(math.MaxInt64)}} {
		if out, err := source.Load(t.Context()); err != nil || len(out) != 1 || out[0].Version() != source.Version {
			t.Fatal("valid schema/version boundary rejected", err)
		}
	}
	source := TransferMigrationSource{Schema: "session_store", Version: 120}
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
