//go:build integration

package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestApplyPathsAcrossTheDatabaseClock reads PostgreSQL's clock and judges
// application-stamped observation deadlines and stamps against it, with the
// application clock leading and trailing the database.
func TestApplyPathsAcrossTheDatabaseClock(t *testing.T) {
	dsn := os.Getenv("IDENTITY_SESSION_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" {
		t.Fatal("explicit disposable loopback PostgreSQL required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	caller := testSession(t)
	for _, tc := range databaseSkews() {
		t.Run(tc.name, func(t *testing.T) {
			var now time.Time
			if err := conn.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			// The application read started -offset after database time.
			start := now.Add(-tc.offset)
			until := start.Add(20 * time.Second)
			if got := !beyondObservationCeiling(until, now); got != tc.admitted {
				t.Fatalf("observation ceiling admitted=%v, want %v", got, tc.admitted)
			}
			if got := !stampedAhead(now, start); got != tc.admitted {
				t.Fatalf("stamp admitted=%v, want %v", got, tc.admitted)
			}
			if got := judgeAnonymousDisposalTime(caller, true, until, now) == nil; got != tc.admitted {
				t.Fatalf("anonymous disposal admitted=%v, want %v", got, tc.admitted)
			}
		})
	}
}
