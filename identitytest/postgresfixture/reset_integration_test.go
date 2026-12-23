//go:build integration

package postgresfixture_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest/postgresfixture"
	"github.com/faustbrian/go-postgres/v3/postgrestest"
)

func TestIdentitytestResetIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	database, err := postgresfixture.Open(t, ctx, postgrestest.Config{
		Image: integrationImage, CleanupTimeout: 10 * time.Second,
		Setup: func(ctx context.Context, dsn string) error {
			pool, err := connect(ctx, dsn)
			if err != nil {
				return err
			}
			defer shutdown(t, pool)
			_, err = pool.SQLDB().ExecContext(ctx, `CREATE SCHEMA fixture_ns;
CREATE TABLE fixture_ns.parent (id integer PRIMARY KEY);
CREATE TABLE fixture_ns.child (id integer PRIMARY KEY, parent integer NOT NULL REFERENCES fixture_ns.parent(id));
CREATE TABLE public.untouched (id integer PRIMARY KEY);
CREATE SCHEMA other_ns;
CREATE TABLE fixture_ns.measure (id integer NOT NULL) PARTITION BY RANGE (id);
CREATE TABLE other_ns.measure_outside PARTITION OF fixture_ns.measure FOR VALUES FROM (0) TO (1000);
CREATE TABLE other_ns.events (id integer NOT NULL) PARTITION BY RANGE (id);
CREATE TABLE fixture_ns.events_inside PARTITION OF other_ns.events FOR VALUES FROM (0) TO (1000);
CREATE TABLE fixture_ns.base_rows (id integer);
CREATE TABLE other_ns.child_rows () INHERITS (fixture_ns.base_rows)`)
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := connect(ctx, database.DSN())
	if err != nil {
		t.Fatal(err)
	}
	defer shutdown(t, pool)
	db := pool.SQLDB()
	exec := func(query string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	count := func(table string) int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	reset := func(ns string) (postgresfixture.IdentitytestResetResult, error) {
		return postgresfixture.IdentitytestReset(t, ctx, database, postgresfixture.IdentitytestResetRequest{Namespace: ns})
	}
	exec(`INSERT INTO fixture_ns.parent SELECT generate_series(1, 3); INSERT INTO fixture_ns.child VALUES (1, 1), (2, 2); INSERT INTO public.untouched VALUES (1)`)
	// Cross-schema partitions and inheritance: rows stored in fixture_ns
	// relations are reset; rows stored in other_ns relations are not.
	exec(`INSERT INTO fixture_ns.measure VALUES (1), (2); INSERT INTO other_ns.events VALUES (5), (6), (7);
INSERT INTO fixture_ns.base_rows VALUES (1); INSERT INTO other_ns.child_rows VALUES (2), (3)`)

	t.Run("reserved and non-fixture schemas", func(t *testing.T) {
		exec(`CREATE SCHEMA later_ns; CREATE TABLE later_ns.rows (id integer); INSERT INTO later_ns.rows VALUES (1)`)
		for _, ns := range []string{"public", "pg_catalog", "information_schema", "pg_toast", "later_ns", "missing_ns", "Fixture_ns"} {
			if got, err := reset(ns); !errors.Is(err, postgresfixture.ErrNamespace) || got.RemovedCount != 0 {
				t.Fatalf("%s: refused namespace was reset: %v", ns, err)
			}
		}
		if count("public.untouched") != 1 || count("later_ns.rows") != 1 || count("fixture_ns.parent") != 3 {
			t.Fatal("a refused reset deleted rows")
		}
	})

	t.Run("concurrent lock holder times out without deletion", func(t *testing.T) {
		holder, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := holder.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `LOCK TABLE ONLY fixture_ns.parent IN ACCESS SHARE MODE`); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		_, resetErr := reset("fixture_ns")
		waited := time.Since(started)
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		// Return the test pool's only connection before counting rows.
		if err := holder.Close(); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(resetErr, postgresfixture.ErrReset) || waited > 30*time.Second {
			t.Fatal("a held lock did not fail the reset within its lock timeout", resetErr, waited)
		}
		if count("fixture_ns.parent") != 3 || count("fixture_ns.child") != 2 || count("ONLY fixture_ns.base_rows") != 1 {
			t.Fatal("a timed-out reset deleted rows")
		}
	})

	t.Run("cross-schema reference fails without cascading", func(t *testing.T) {
		exec(`CREATE TABLE public.referrer (parent integer REFERENCES fixture_ns.parent(id)); INSERT INTO public.referrer VALUES (3)`)
		if _, err := reset("fixture_ns"); !errors.Is(err, postgresfixture.ErrReset) {
			t.Fatal("a reference from another schema did not fail the reset", err)
		}
		if count("fixture_ns.parent") != 3 || count("fixture_ns.child") != 2 || count("public.referrer") != 1 {
			t.Fatal("a failed reset deleted rows")
		}
		exec(`DROP TABLE public.referrer`)
	})

	t.Run("row limit fails closed", func(t *testing.T) {
		exec(`INSERT INTO fixture_ns.parent SELECT generate_series(4, 100001)`)
		if got, err := reset("fixture_ns"); !errors.Is(err, postgresfixture.ErrLimit) || got.RemovedCount != 0 {
			t.Fatal("more than the row limit was reset", err)
		}
		if count("fixture_ns.parent") != 100001 {
			t.Fatal("an over-limit reset deleted rows")
		}
		exec(`DELETE FROM fixture_ns.parent WHERE id > 3`)
	})

	t.Run("changed marker is refused", func(t *testing.T) {
		var name string
		if err := db.QueryRowContext(ctx, `SELECT current_database()`).Scan(&name); err != nil {
			t.Fatal(err)
		}
		var original string
		if err := db.QueryRowContext(ctx, `SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = current_database()`).Scan(&original); err != nil {
			t.Fatal(err)
		}
		exec(`COMMENT ON DATABASE "` + name + `" IS 'not the fixture'`)
		if _, err := reset("fixture_ns"); !errors.Is(err, postgresfixture.ErrNotFixture) {
			t.Fatal("a database without the fixture marker was reset", err)
		}
		if count("fixture_ns.parent") != 3 {
			t.Fatal("a refused reset deleted rows")
		}
		exec(`COMMENT ON DATABASE "` + name + `" IS '` + original + `'`)
	})

	t.Run("reset removes only the namespace rows", func(t *testing.T) {
		// parent 3 + child 2 + events_inside 3 + base_rows' own 1 row.
		got, err := reset("fixture_ns")
		if err != nil || got.RemovedCount != 9 {
			t.Fatal("fixture namespace was not reset with its exact count", got.RemovedCount, err)
		}
		if count("fixture_ns.parent") != 0 || count("fixture_ns.child") != 0 || count("public.untouched") != 1 || count("later_ns.rows") != 1 {
			t.Fatal("reset removed the wrong rows")
		}
		if count("fixture_ns.events_inside") != 0 || count("ONLY fixture_ns.base_rows") != 0 {
			t.Fatal("reset left rows stored in namespace partitions or parents")
		}
		if count("other_ns.measure_outside") != 2 || count("other_ns.child_rows") != 2 {
			t.Fatal("reset removed rows stored in another schema's partition or inheritance child")
		}
		if got, err := reset("fixture_ns"); !errors.Is(err, postgresfixture.ErrNotFound) || got.RemovedCount != 0 {
			t.Fatal("empty repeat invented a count", err)
		}
	})
}

func TestIdentitytestResetRefusesDatabaseNotOpenedByFixture(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	foreign, err := postgrestest.Open(ctx, postgrestest.Config{
		Image: integrationImage, CleanupTimeout: 10 * time.Second,
		Setup: func(ctx context.Context, dsn string) error {
			pool, err := connect(ctx, dsn)
			if err != nil {
				return err
			}
			defer shutdown(t, pool)
			_, err = pool.SQLDB().ExecContext(ctx, `CREATE SCHEMA fixture_ns; CREATE TABLE fixture_ns.rows (id integer); INSERT INTO fixture_ns.rows VALUES (1)`)
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = foreign.Shutdown(ctx)
	})
	if _, err := postgresfixture.IdentitytestReset(t, ctx, foreign, postgresfixture.IdentitytestResetRequest{Namespace: "fixture_ns"}); !errors.Is(err, postgresfixture.ErrNotFixture) {
		t.Fatal("a database the fixture did not open was reset", err)
	}
	pool, err := connect(ctx, foreign.DSN())
	if err != nil {
		t.Fatal(err)
	}
	defer shutdown(t, pool)
	var n int
	if err := pool.SQLDB().QueryRowContext(ctx, `SELECT count(*) FROM fixture_ns.rows`).Scan(&n); err != nil || n != 1 {
		t.Fatal("a refused reset deleted rows from a foreign database", err)
	}
}
