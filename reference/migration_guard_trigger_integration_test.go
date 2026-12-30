//go:build integration

package reference

import (
	"context"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// A guard trigger is ready only while it is attached, fires in ordinary
// sessions and still calls its guard function with its timing, events and
// UPDATE OF columns. Dropped, disabled, replica-only and repointed triggers
// are not ready; an unrecorded trigger is a discovery collision.
func TestMigrationGuardTriggerReadiness(t *testing.T) {
	port := os.Getenv("IDENTITY_REFERENCE_POSTGRES_PORT")
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		t.Fatal("disposable loopback PostgreSQL required")
	}
	credential, err := os.ReadFile(os.Getenv("IDENTITY_REFERENCE_PASSWORD_FILE"))
	if err != nil || len(credential) > 128 {
		t.Fatal("disposable fixture credential required")
	}
	dsn := (&url.URL{Scheme: "postgres", User: url.UserPassword("postgres", strings.TrimSpace(string(credential))), Host: net.JoinHostPort("127.0.0.1", port), Path: "/identity_test", RawQuery: "sslmode=disable&search_path=public"}).String()
	clear(credential)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool, err := database.New(ctx, database.Config{DSN: dsn})
	if err != nil {
		t.Fatal("disposable primary unavailable")
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if _, err := pool.Raw().Exec(cleanup, `DROP SCHEMA IF EXISTS trigger_guard CASCADE; DROP FUNCTION IF EXISTS public.trigger_guard_locked(text)`); err != nil {
			t.Error("trigger guard schema cleanup failed", err)
		}
		if err := pool.Close(cleanup); err != nil {
			t.Error("primary cleanup failed")
		}
	})
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal(sql, err)
		}
	}
	exec(`CREATE SCHEMA trigger_guard;
CREATE TABLE trigger_guard.ledger(id text PRIMARY KEY, a text, b text, c text);
CREATE FUNCTION trigger_guard.keep_ledger() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'immutable'; END$$;
CREATE FUNCTION trigger_guard.allow_ledger() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$;
CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger();
CREATE TRIGGER keep_columns BEFORE UPDATE OF b,a ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger();
CREATE TRIGGER keep_conditional BEFORE UPDATE ON trigger_guard.ledger FOR EACH ROW WHEN (OLD.c IS DISTINCT FROM NEW.c) EXECUTE FUNCTION trigger_guard.keep_ledger();
CREATE FUNCTION public.trigger_guard_locked(value text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$SELECT value IS NOT NULL$$;
CREATE TRIGGER keep_qualified BEFORE UPDATE ON trigger_guard.ledger FOR EACH ROW WHEN (public.trigger_guard_locked(OLD.a)) EXECUTE FUNCTION trigger_guard.keep_ledger();`)
	state := &storeState{pool: pool, config: VelocityStoreConfiguration{Schema: "trigger_guard_risk"}}
	guard := migrationGuard{version: 1, schema: "trigger_guard", tables: []string{"ledger"}, functions: []string{"keep_ledger"}, triggers: []migrationTrigger{
		{table: "ledger", name: "keep_ledger", function: "keep_ledger", before: true, row: true, update: true, del: true},
		{table: "ledger", name: "keep_columns", function: "keep_ledger", before: true, row: true, update: true, columns: []string{"a", "b"}},
		{table: "ledger", name: "keep_conditional", function: "keep_ledger", before: true, row: true, update: true, when: "(old.c IS DISTINCT FROM new.c)"},
		// Readiness deparses with search_path pinned to pg_catalog, so a
		// function on the session's search_path is still schema-qualified.
		{table: "ledger", name: "keep_qualified", function: "keep_ledger", before: true, row: true, update: true, when: "public.trigger_guard_locked(old.a)"},
	}}
	catalog := []migrationHistory{{namespace: "trigger_guard", owners: map[migrations.Version]ModuleID{1: "identity/postgres"}, guards: []migrationGuard{guard}}}
	ready := func(want bool, row string) {
		t.Helper()
		present, err := readinessSchemaPresent(ctx, state, catalog)
		if err != nil || present != want {
			t.Fatal(row, present, err)
		}
	}
	var deparsed string
	if err := pool.Raw().QueryRow(ctx, `SELECT substring(pg_catalog.pg_get_triggerdef(t.oid) from ' WHEN \((.*)\) EXECUTE FUNCTION ') FROM pg_catalog.pg_trigger t WHERE t.tgname='keep_conditional'`).Scan(&deparsed); err != nil || deparsed != "(old.c IS DISTINCT FROM new.c)" {
		t.Fatal("a guard's WHEN is PostgreSQL's deparsed condition", deparsed, err)
	}
	var unpinned string
	if err := pool.Raw().QueryRow(ctx, `SELECT substring(pg_catalog.pg_get_triggerdef(t.oid) from ' WHEN \((.*)\) EXECUTE FUNCTION ') FROM pg_catalog.pg_trigger t WHERE t.tgname='keep_qualified'`).Scan(&unpinned); err != nil || unpinned == "public.trigger_guard_locked(old.a)" {
		t.Fatal("the session search_path must change the deparsed WHEN for this row to prove the pin", unpinned, err)
	}
	ready(true, "attached enabled guard triggers are ready")
	exec(`ALTER TABLE trigger_guard.ledger ENABLE ALWAYS TRIGGER keep_ledger`)
	ready(true, "an always-enabled guard trigger is ready")
	for _, row := range []struct{ breakSQL, restoreSQL, name string }{
		{`ALTER TABLE trigger_guard.ledger DISABLE TRIGGER keep_ledger`, `ALTER TABLE trigger_guard.ledger ENABLE TRIGGER keep_ledger`, "disabled"},
		{`ALTER TABLE trigger_guard.ledger ENABLE REPLICA TRIGGER keep_ledger`, `ALTER TABLE trigger_guard.ledger ENABLE TRIGGER keep_ledger`, "replica-only"},
		{`DROP TRIGGER keep_ledger ON trigger_guard.ledger`, `CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`, "dropped with its function kept"},
		{`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.allow_ledger()`,
			`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`, "repointed at a no-op function"},
		{`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger AFTER UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`,
			`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`, "moved after the row change"},
		{`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`,
			`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`, "no longer guarding deletes"},
		{`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH STATEMENT EXECUTE FUNCTION trigger_guard.keep_ledger()`,
			`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`, "per statement instead of per row"},
		{`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW WHEN (false) EXECUTE FUNCTION trigger_guard.keep_ledger()`,
			`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`, "WHEN (false) conditional"},
		{`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger('bypass')`,
			`DROP TRIGGER keep_ledger ON trigger_guard.ledger; CREATE TRIGGER keep_ledger BEFORE UPDATE OR DELETE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`, "argument-carrying"},
		{`DROP TRIGGER keep_conditional ON trigger_guard.ledger; CREATE TRIGGER keep_conditional BEFORE UPDATE ON trigger_guard.ledger FOR EACH ROW WHEN (OLD.b IS DISTINCT FROM NEW.b) EXECUTE FUNCTION trigger_guard.keep_ledger()`,
			`DROP TRIGGER keep_conditional ON trigger_guard.ledger; CREATE TRIGGER keep_conditional BEFORE UPDATE ON trigger_guard.ledger FOR EACH ROW WHEN (OLD.c IS DISTINCT FROM NEW.c) EXECUTE FUNCTION trigger_guard.keep_ledger()`, "changed WHEN"},
		{`DROP TRIGGER keep_conditional ON trigger_guard.ledger; CREATE TRIGGER keep_conditional BEFORE UPDATE ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`,
			`DROP TRIGGER keep_conditional ON trigger_guard.ledger; CREATE TRIGGER keep_conditional BEFORE UPDATE ON trigger_guard.ledger FOR EACH ROW WHEN (OLD.c IS DISTINCT FROM NEW.c) EXECUTE FUNCTION trigger_guard.keep_ledger()`, "WHEN removed"},
		{`DROP TRIGGER keep_columns ON trigger_guard.ledger; CREATE TRIGGER keep_columns BEFORE UPDATE OF a ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`,
			`DROP TRIGGER keep_columns ON trigger_guard.ledger; CREATE TRIGGER keep_columns BEFORE UPDATE OF a,b ON trigger_guard.ledger FOR EACH ROW EXECUTE FUNCTION trigger_guard.keep_ledger()`, "narrowed UPDATE OF columns"},
	} {
		exec(row.breakSQL)
		ready(false, "a "+row.name+" guard trigger stayed ready")
		exec(row.restoreSQL)
		ready(true, "a restored guard trigger is ready ("+row.name+")")
	}
	// Discovery: an unrecorded trigger collides even without its function.
	collision := migrationGuard{version: 1, schema: "trigger_guard", triggers: []migrationTrigger{{table: "ledger", name: "keep_columns"}}}
	if exists, err := collision.exists(ctx, state); err != nil || !exists {
		t.Fatal("an unrecorded guard trigger did not collide", exists, err)
	}
	absent := migrationGuard{version: 1, schema: "trigger_guard", triggers: []migrationTrigger{{table: "ledger", name: "absent_trigger"}}}
	if exists, err := absent.exists(ctx, state); err != nil || exists {
		t.Fatal("an absent guard trigger collided", exists, err)
	}
}
