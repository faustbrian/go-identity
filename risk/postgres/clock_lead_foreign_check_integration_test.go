//go:build integration

package postgres

import (
	"context"
	"errors"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// clockLeadForeignSchema creates a task-owned schema holding a populated
// counter_charges table with only the original CHECK, and returns a
// connection with the schema dropped on cleanup.
func clockLeadForeignSchema(t *testing.T) (context.Context, *pgx.Conn, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	dsn := os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN")
	c, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || c.Host != "127.0.0.1" || c.Database != "identity_test" {
		t.Fatal("explicit task-owned loopback database required")
	}
	db, err := pgx.ConnectConfig(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	schema := "clock_lead_" + strings.ToLower(strings.ReplaceAll(string(id), "-", "_"))
	quoted := pgx.Identifier{schema}.Sanitize()
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := db.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Error(err)
		}
		_ = db.Close(cleanup)
	})
	if _, err := db.Exec(ctx, "CREATE SCHEMA "+quoted+";\nCREATE TABLE "+quoted+".counter_charges(prepared_at timestamptz NOT NULL, observed_at timestamptz NOT NULL, CHECK (isfinite(prepared_at) AND prepared_at<=observed_at));\nINSERT INTO "+quoted+".counter_charges VALUES(clock_timestamp()-interval '1 second',clock_timestamp())"); err != nil {
		t.Fatal(err)
	}
	return ctx, db, schema
}

func clockLeadForeignChecks(t *testing.T, ctx context.Context, db *pgx.Conn, schema string) map[string]string {
	t.Helper()
	rows, err := db.Query(ctx, `SELECT conname, convalidated::text || ' ' || pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=($1||'.counter_charges')::regclass AND contype='c'`, pgx.Identifier{schema}.Sanitize())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, def string
		if err := rows.Scan(&name, &def); err != nil {
			t.Fatal(err)
		}
		out[name] = def
	}
	return out
}

func clockLeadForeignRun(ctx context.Context, db *pgx.Conn, stage migrations.Migration) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, stage.UpSQL()); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

// TestClockLeadSwapRefusesAForeignReplacementCheck installs a same-named
// replacement check that the swap did not add. Every stage refuses it with
// SQLSTATE 55000 and changes nothing, so the original check is never dropped.
// A genuine history still reruns every stage.
func TestClockLeadSwapRefusesAForeignReplacementCheck(t *testing.T) {
	t.Run("foreign check", func(t *testing.T) {
		ctx, db, schema := clockLeadForeignSchema(t)
		if _, err := db.Exec(ctx, "ALTER TABLE "+pgx.Identifier{schema, "counter_charges"}.Sanitize()+" ADD CONSTRAINT counter_charges_prepared_at_lead_check CHECK (true)"); err != nil {
			t.Fatal(err)
		}
		before := clockLeadForeignChecks(t, ctx, db, schema)
		history, err := (CounterChargeClockLeadMigrationSource{Schema: schema, Version: 900}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, stage := range history {
			err := clockLeadForeignRun(ctx, db, stage)
			var refused *pgconn.PgError
			if !errors.As(err, &refused) || refused.Code != "55000" || !strings.Contains(refused.Message, "is not the check this migration installed") {
				t.Fatal("stage adopted a foreign replacement check", stage.Name(), err)
			}
			t.Logf("%s refused: %v", stage.Name(), err)
		}
		if after := clockLeadForeignChecks(t, ctx, db, schema); !maps.Equal(before, after) {
			t.Fatal("refused stages changed the installed checks", before, after)
		}
	})
	t.Run("printing drift after expand", func(t *testing.T) {
		// A PostgreSQL major upgrade may print the expression differently, so
		// the digest in the binding goes stale; the marker still owns it.
		ctx, db, schema := clockLeadForeignSchema(t)
		history, err := (CounterChargeClockLeadMigrationSource{Schema: schema, Version: 900}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := clockLeadForeignRun(ctx, db, history[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, "COMMENT ON CONSTRAINT counter_charges_prepared_at_lead_check ON "+pgx.Identifier{schema, "counter_charges"}.Sanitize()+" IS '"+clockLeadMarker+"0123456789abcdef0123456789abcdef'"); err != nil {
			t.Fatal(err)
		}
		for _, stage := range history {
			for range 2 {
				if err := clockLeadForeignRun(ctx, db, stage); err != nil {
					t.Fatal("stage refused its own check after printing drift", stage.Name(), err)
				}
			}
		}
		checks := clockLeadForeignChecks(t, ctx, db, schema)
		if len(checks) != 1 || !strings.HasPrefix(checks["counter_charges_prepared_at_lead_check"], "true ") {
			t.Fatal("swap did not finish after printing drift", checks)
		}
	})
	t.Run("genuine rerun", func(t *testing.T) {
		ctx, db, schema := clockLeadForeignSchema(t)
		history, err := (CounterChargeClockLeadMigrationSource{Schema: schema, Version: 900}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, stage := range history {
			for range 2 {
				if err := clockLeadForeignRun(ctx, db, stage); err != nil {
					t.Fatal("genuine stage rerun refused", stage.Name(), err)
				}
			}
		}
		checks := clockLeadForeignChecks(t, ctx, db, schema)
		if len(checks) != 1 || !strings.HasPrefix(checks["counter_charges_prepared_at_lead_check"], "true ") {
			t.Fatal("genuine history did not finish", checks)
		}
	})
}
