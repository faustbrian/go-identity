//go:build integration

package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// TestOriginStampsAcrossDatabaseTime judges application-stamped originals
// against PostgreSQL time with the application clock ahead of and behind the
// database: an email-change origin, and a challenge the database stamped
// beside its application-stamped flow (phone reset and phone signup sends).
// Within identity.MaximumStampLead both directions are admitted; beyond it
// the origin is refused, and expiry is still decided on database time.
func TestOriginStampsAcrossDatabaseTime(t *testing.T) {
	ctx, db, _ := otpDatabase(t)
	for _, tc := range []struct {
		name     string
		ahead    time.Duration
		admitted bool
	}{
		{"application 2s ahead", 2 * time.Second, true},
		{"application 100ms behind", -100 * time.Millisecond, true},
		{"application beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var database time.Time
			if err := db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&database); err != nil {
				t.Fatal(err)
			}
			stamp := database.Add(tc.ahead).UTC()
			if got := emailChangeOriginCurrent(stamp.Truncate(time.Second), stamp.Add(time.Minute), database); got != tc.admitted {
				t.Fatal("email change origin across clocks", tc.ahead, got)
			}
			if got := stampedWithinFlow(database, stamp); got != tc.admitted {
				t.Fatal("database challenge within an application flow", tc.ahead, got)
			}
			if emailChangeOriginCurrent(database.Add(-time.Minute), database, database) {
				t.Fatal("expired email change origin admitted on database time")
			}
		})
	}
}
