package magiclinkhttp

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// TestSigninSessionCurrentJudgesDatabaseStampsOnTheApplicationClock covers
// magic-link consume and delivery: the session is stamped on the database clock, which
// may lead this host's application clock.
func TestSigninSessionCurrentJudgesDatabaseStampsOnTheApplicationClock(t *testing.T) {
	stamped := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: 30 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec := session.SessionSpec{Remember: remember, IssuedAt: stamped, LastActivityAt: stamped}
	validUntil := stamped.Add(time.Minute)
	if !signinSessionCurrent(spec, stamped, validUntil, stamped.Add(-100*time.Millisecond)) {
		t.Fatal("app clock trailing the database stamp by 100ms denied")
	}
	if signinSessionCurrent(spec, stamped, validUntil, stamped.Add(-(identity.MaximumStampLead + time.Second))) {
		t.Fatal("stamp beyond the maximum lead admitted")
	}
	if signinSessionCurrent(spec, stamped, validUntil, validUntil) {
		t.Fatal("expired authentication admitted")
	}
}
