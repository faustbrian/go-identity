package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// skewCase7861 places database time relative to an application stamp.
type skewCase7861 struct {
	name     string
	offset   time.Duration
	admitted bool
}

func skewCases7861() []skewCase7861 {
	return []skewCase7861{
		{"database trails the application stamp by 2s", -2 * time.Second, true},
		{"database leads the application stamp by 100ms", 100 * time.Millisecond, true},
		{"database trails beyond the maximum lead", -identity.MaximumStampLead - time.Millisecond, false},
	}
}

// A bearer alias is stamped on database time and read on the application
// clock: the reader trailing or leading it within the bounded lead admits it.
func TestBearerAliasTimeJudgesTheDatabaseStampAcrossClocks(t *testing.T) {
	issued := time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)
	expires := issued.Add(time.Minute)
	for _, tc := range []skewCase7861{
		{"database stamp leads the reader by 2s", -2 * time.Second, true},
		{"database stamp trails the reader by 100ms", 100 * time.Millisecond, true},
		{"database stamp leads beyond the maximum lead", -identity.MaximumStampLead - time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// offset places the application reader relative to the stamp.
			if got := bearerAliasTimeValid(issued.Add(tc.offset), issued, expires); got != tc.admitted {
				t.Fatalf("admitted=%v, want %v", got, tc.admitted)
			}
		})
	}
	if bearerAliasTimeValid(expires, issued, expires) {
		t.Fatal("expired alias admitted")
	}
}

// MFA-consumed pre-auth and trusted-device completion check the
// application-stamped flow on database time.
func TestPreAuthCheckJudgesIssuedAtAcrossClocks(t *testing.T) {
	issued := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	record := testPreAuth(t, issued)
	s, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range skewCases7861() {
		t.Run(tc.name, func(t *testing.T) {
			if got := preAuthCheckAcrossClocks(record, s.Binding, s.Cookie, issued.Add(tc.offset)); got != tc.admitted {
				t.Fatalf("admitted=%v, want %v", got, tc.admitted)
			}
		})
	}
	if preAuthCheckAcrossClocks(record, s.Binding, s.Cookie, s.Binding.ExpiresAt) {
		t.Fatal("expired flow admitted")
	}
}

// Trusted-device completion judges the application-stamped session and proof
// on database time.
func TestTrustedDeviceIssueTimeJudgesStampsAcrossClocks(t *testing.T) {
	record := testSession(t)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	issued := spec.IssuedAt
	for _, tc := range skewCases7861() {
		t.Run(tc.name, func(t *testing.T) {
			if got := trustedDeviceIssueTimeValid(record, "session-issue", issued.Add(time.Minute), issued.Add(time.Minute), issued.Add(tc.offset)); got != tc.admitted {
				t.Fatalf("admitted=%v, want %v", got, tc.admitted)
			}
		})
	}
	if trustedDeviceIssueTimeValid(record, "session-issue", issued, issued.Add(time.Minute), issued) {
		t.Fatal("expired device admitted")
	}
}
