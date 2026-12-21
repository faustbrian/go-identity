//go:build integration

package postgresfixture_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest/postgresfixture"
	postgres "github.com/faustbrian/go-postgres/v3"
	"github.com/faustbrian/go-postgres/v3/postgrestest"
)

// The digest is the local PostgreSQL 18 Alpine image admitted for this fixture.
// No existing database service or caller-supplied DSN is used.
const integrationImage = "postgres@sha256:ff64c9e3bdf8e2120107d3559de8db314e8305f7e38c5105903c6295876738ff"

func TestPostgresFixtureIntegration(t *testing.T) {
	var ownedDSN string
	setupCalls := 0
	t.Run("migration and ordinary record", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		database, err := postgresfixture.Open(t, ctx, postgrestest.Config{
			Image: integrationImage, CleanupTimeout: 10 * time.Second,
			Setup: func(ctx context.Context, dsn string) error {
				setupCalls++
				pool, err := connect(ctx, dsn)
				if err != nil {
					return errors.New("synthetic migration connection failed")
				}
				defer shutdown(t, pool)
				_, err = pool.SQLDB().ExecContext(ctx, "CREATE TABLE fixture_record (id integer PRIMARY KEY, label text NOT NULL)")
				if err != nil {
					return errors.New("synthetic migration failed")
				}
				return nil
			},
		})
		if err != nil {
			t.Fatal("isolated fixture setup failed")
		}
		ownedDSN = database.DSN()
		t.Logf("owned fixture container: %s", database.Container().GetContainerID())
		pool, err := connect(ctx, ownedDSN)
		if err != nil {
			t.Fatal("ordinary consumer connection failed")
		}
		t.Cleanup(func() { shutdown(t, pool) })
		if _, err := pool.SQLDB().ExecContext(ctx, "INSERT INTO fixture_record (id, label) VALUES ($1, $2)", 7, "synthetic-record"); err != nil {
			t.Fatal("ordinary synthetic record insert failed")
		}
		var id int
		var label string
		if err := pool.SQLDB().QueryRowContext(ctx, "SELECT id, label FROM fixture_record WHERE id = $1", 7).Scan(&id, &label); err != nil {
			t.Fatal("ordinary synthetic record read failed")
		}
		if id != 7 || label != "synthetic-record" || setupCalls != 1 {
			t.Fatal("migration callback or ordinary record result changed")
		}
	})
	if ownedDSN == "" {
		t.Fatal("fixture did not reach owned database acceptance")
	}
	assertReleased(t, ownedDSN)

	t.Run("native setup failure releases fixture", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		var failedDSN string
		calls := 0
		database, err := postgresfixture.Open(t, ctx, postgrestest.Config{
			Image: integrationImage, CleanupTimeout: 10 * time.Second,
			Setup: func(ctx context.Context, dsn string) error {
				calls++
				pool, err := connect(ctx, dsn)
				if err != nil {
					return errors.New("failure-case database was unavailable before setup")
				}
				defer shutdown(t, pool)
				var marker int
				if pool.SQLDB().QueryRowContext(ctx, "SELECT 1").Scan(&marker) != nil || marker != 1 {
					return errors.New("failure-case database was not ready")
				}
				failedDSN = dsn
				return errors.New("intentional synthetic migration failure")
			},
		})
		if database != nil || !errors.Is(err, postgresfixture.ErrOpen) || calls != 1 || failedDSN == "" {
			t.Fatal("native setup failure was not preserved after reaching PostgreSQL")
		}
		assertReleased(t, failedDSN)
	})
}

func connect(ctx context.Context, dsn string) (*postgres.Pool, error) {
	return postgres.Connect(ctx, postgres.Config{
		DSN: dsn, ResolveDSN: postgres.ResolveNativeDSN,
		StartupPolicy: postgres.StartupPing, MaxConns: 1,
		ConnectTimeout: time.Second, PingTimeout: time.Second,
	})
}

func shutdown(t *testing.T, pool *postgres.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if pool.Shutdown(ctx) != nil {
		t.Error("owned consumer pool cleanup failed")
	}
}

func assertReleased(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	pool, err := connect(ctx, dsn)
	if err == nil {
		shutdown(t, pool)
		t.Fatal("released fixture still accepted a connection")
	}
}
