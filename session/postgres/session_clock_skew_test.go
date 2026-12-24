package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// databaseSkew places database time relative to an application read start
// that stamped an observation deadline 20s after it.
type databaseSkew struct {
	name     string
	offset   time.Duration
	admitted bool
}

func databaseSkews() []databaseSkew {
	return []databaseSkew{
		{"database trails the application by 2s", -2 * time.Second, true},
		{"database leads the application by 100ms", 100 * time.Millisecond, true},
		{"database trails beyond the maximum lead", -identity.MaximumStampLead - time.Millisecond, false},
	}
}

// Observation deadlines are stamped on the application clock as a read start
// plus at most 20s and judged on database time by the rotation, update,
// revocation, last-login-method, MFA action, OIDC end-session and anonymous
// disposal apply paths. The read start may lead database time within the
// bounded lead.
func TestObservationCeilingAdmitsTheBoundedLead(t *testing.T) {
	start := time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)
	until := start.Add(20 * time.Second)
	for _, tc := range databaseSkews() {
		t.Run(tc.name, func(t *testing.T) {
			now := start.Add(tc.offset)
			if got := !beyondObservationCeiling(until, now); got != tc.admitted {
				t.Fatalf("admitted=%v, want %v", got, tc.admitted)
			}
		})
	}
}

// A stamp written on another clock is admitted up to the bounded lead.
func TestStampedAheadAdmitsTheBoundedLead(t *testing.T) {
	stamp := time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)
	for _, tc := range databaseSkews() {
		t.Run(tc.name, func(t *testing.T) {
			if got := !stampedAhead(stamp.Add(tc.offset), stamp); got != tc.admitted {
				t.Fatalf("admitted=%v, want %v", got, tc.admitted)
			}
		})
	}
}

// Revoke-set and anonymous disposal judge an application-stamped deadline on
// database time.
func TestApplyDeadlinesJudgeTheObservationAcrossClocks(t *testing.T) {
	caller := testSession(t)
	spec, err := caller.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	start := spec.IssuedAt
	until := start.Add(20 * time.Second)
	for _, tc := range databaseSkews() {
		t.Run(tc.name, func(t *testing.T) {
			now := start.Add(tc.offset)
			if got := judgeSetDeadline(caller, until, now) == nil; got != tc.admitted {
				t.Fatalf("revoke set admitted=%v, want %v", got, tc.admitted)
			}
			if got := judgeAnonymousDisposalTime(caller, true, until, now) == nil; got != tc.admitted {
				t.Fatalf("anonymous disposal admitted=%v, want %v", got, tc.admitted)
			}
		})
	}
}
