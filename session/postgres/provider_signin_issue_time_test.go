package postgres

import (
	"testing"
	"time"
)

// The caller stamps a provider session on its application clock. A database
// clock trailing that stamp must not deny the new session, while the proof
// and session deadlines are still decided on database time.
func TestProviderSigninIssueTimeJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	record := testSession(t)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	issued, proofExpires := spec.IssuedAt, spec.Authentication.Proof.ExpiresAt
	for _, tc := range []struct {
		name     string
		database time.Time
		valid    bool
	}{
		{"database trails the application stamp", issued.Add(-100 * time.Millisecond), true},
		{"database at the application stamp", issued, true},
		{"database just before the proof expires", proofExpires.Add(-time.Nanosecond), true},
		{"database at proof expiry", proofExpires, false},
		{"database after proof expiry", proofExpires.Add(time.Minute), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := providerSigninIssueTimeValid(record, tc.database); got != tc.valid {
				t.Fatalf("valid=%v, want %v", got, tc.valid)
			}
		})
	}
}
