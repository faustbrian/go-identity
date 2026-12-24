package session

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// A stateless view of an OTP or magic-link session carries SessionStart from
// the database clock, while BoundAt and now are the application clock that
// binds and reads it.
func TestStatelessViewJudgesTheSessionStartAcrossClocks(t *testing.T) {
	bound := time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		dbAhead  time.Duration
		admitted bool
	}{
		{"database leads by 2s", 2 * time.Second, true},
		{"database trails by 100ms", -100 * time.Millisecond, true},
		{"database leads beyond the maximum lead", identity.MaximumStampLead + time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := bound.Add(tc.dbAhead)
			r := statelessRecord{BoundAt: bound, View: statelessWireView{
				Scope:   StatelessSessionScope{TenantID: "tenant-a", UserID: "user-a", FamilyID: "family-a", SessionID: "session-a"},
				Version: 1, FamilyVersion: 1, Remember: BrowserSession, Authentication: AuthenticationOTP,
				AuthenticatedAt: start, SessionStart: start, ExpiresAt: bound.Add(time.Minute),
			}}
			if got := r.validAt("tenant-a", bound, time.Hour); got != tc.admitted {
				t.Fatalf("admitted=%v, want %v", got, tc.admitted)
			}
		})
	}
}
