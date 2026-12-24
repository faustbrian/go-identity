//go:build integration

package anonymouspostgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestDeletionAndUpgradeTimeAcrossTheDatabaseClock stamps PreparedAt and
// Started with PostgreSQL's clock and judges them with an application clock
// leading and trailing it.
func TestDeletionAndUpgradeTimeAcrossTheDatabaseClock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, os.Getenv("IDENTITY_POSTGRES_TEST_DSN"))
	if err != nil {
		t.Fatal("isolated PostgreSQL required", err)
	}
	defer conn.Close(context.Background())
	for _, tc := range applicationSkews() {
		t.Run(tc.name, func(t *testing.T) {
			var stamp time.Time
			if err := conn.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&stamp); err != nil {
				t.Fatal(err)
			}
			// The same database reading stamps and judges, so only the
			// application clock's offset decides.
			now := stamp
			local := now.Add(tc.ahead)
			if got := deletionTimeAdmitted(now, local, stamp, local.Add(20*time.Second)); got != tc.admitted {
				t.Fatalf("deletion admitted=%v, want %v", got, tc.admitted)
			}
			if tc.ahead <= 0 {
				if got := upgradeTimeAdmitted(now, local, stamp, stamp.Add(20*time.Second)); got != tc.admitted {
					t.Fatalf("upgrade admitted=%v, want %v", got, tc.admitted)
				}
			}
		})
	}
}
