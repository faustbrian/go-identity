package postgres

import (
	"testing"
	"time"
)

// Session admission reads database time after locking, while the application
// clock stamped IssuedAt and LastActivityAt. A database clock trailing those
// stamps must not deny a session issued moments ago, and the idle and
// absolute expiry must still be decided on database time.
func TestSessionAdmissionJudgesOnlyExpiryOnDatabaseTime(t *testing.T) {
	record := testSession(t)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(spec.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		database time.Time
		live     bool
	}{
		{"database trails the application stamp", spec.LastActivityAt.Add(-100 * time.Millisecond), true},
		{"database at the application stamp", spec.LastActivityAt, true},
		{"database just before expiry", lifetime.ExpiresAt.Add(-time.Nanosecond), true},
		{"database at expiry", lifetime.ExpiresAt, false},
		{"database after expiry", lifetime.ExpiresAt.Add(time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sessionLiveAt(record, tc.database); got != tc.live {
				t.Fatalf("live=%v, want %v", got, tc.live)
			}
		})
	}
}
