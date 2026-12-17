package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// RequireSession reads database time after locking, while the application
// clock stamped IssuedAt and LastActivityAt. A database clock trailing those
// stamps within the bounded lead must not deny a session issued moments ago,
// a stamp beyond that lead must, and idle and absolute expiry must still be
// decided on database time.
func TestRequireSessionJudgesStampsOnlyThroughTheBoundedLead(t *testing.T) {
	record := testSession(t)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(spec.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	stamp := spec.LastActivityAt
	for _, tc := range []struct {
		name     string
		database time.Time
		live     bool
	}{
		{"database trails the application stamp", stamp.Add(-100 * time.Millisecond), true},
		{"database trails by the maximum lead", stamp.Add(-session.MaximumStampLead), true},
		{"database trails beyond the maximum lead", stamp.Add(-session.MaximumStampLead - time.Nanosecond), false},
		{"database at the application stamp", stamp, true},
		{"database just before expiry", lifetime.ExpiresAt.Add(-time.Nanosecond), true},
		{"database at expiry", lifetime.ExpiresAt, false},
		{"database after expiry", lifetime.ExpiresAt.Add(time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := skewedAdmissionQuery{record: []byte(wire), database: tc.database}
			err := RequireSession(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, record)
			if (err == nil) != tc.live {
				t.Fatalf("live=%v, want %v: %v", err == nil, tc.live, err)
			}
			if !tc.live && !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("denial is not Forbidden", err)
			}
		})
	}
}
