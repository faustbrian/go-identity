package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// RequireSession reads database time, but a sign-in may have stamped the
// session on the application clock. A database clock that trails those
// stamps within the bounded lead must not deny the session, a stamp beyond
// the lead must, and expiry must still be decided no earlier than database
// time.
func TestRequireSessionJudgesStampsOnlyThroughTheBoundedLead(t *testing.T) {
	record := testSession(t)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	payload, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	life, err := record.Lifetime(spec.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	issued := spec.IssuedAt
	for _, tc := range []struct {
		name     string
		database time.Time
		admitted bool
	}{
		{"database trails the application stamp by 100ms", issued.Add(-100 * time.Millisecond), true},
		{"database trails by 2s", issued.Add(-2 * time.Second), true},
		{"database trails by the maximum lead", issued.Add(-identity.MaximumStampLead), true},
		{"database trails beyond the maximum lead", issued.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database at the stamp", issued, true},
		{"database leads the stamp", issued.Add(100 * time.Millisecond), true},
		{"database just before expiry", life.ExpiresAt.Add(-time.Nanosecond), true},
		{"database at expiry", life.ExpiresAt, false},
		{"database after expiry", life.ExpiresAt.Add(time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := skewedAdmissionQuery{record: payload, database: tc.database}
			err := RequireSession(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, record)
			if (err == nil) != tc.admitted {
				t.Fatalf("admitted=%v, want %v: %v", err == nil, tc.admitted, err)
			}
			if !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("denial is not Forbidden", err)
			}
		})
	}
}
