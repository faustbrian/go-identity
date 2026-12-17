package mfahttp

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// TestCompletionFreshAtJudgesDatabaseStampsOnTheApplicationClock covers TOTP
// and recovery-code completion delivery: IssuedAt and VerifiedAt are stamped
// on the database clock, which may lead this host's application clock.
func TestCompletionFreshAtJudgesDatabaseStampsOnTheApplicationClock(t *testing.T) {
	verified := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: 30 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec := session.SessionSpec{Remember: remember, IssuedAt: verified, LastActivityAt: verified}
	primaryAt, validUntil, primaryUntil := verified.Add(-time.Minute), verified.Add(time.Minute), verified.Add(2*time.Minute)
	if !completionFreshAt(spec, verified, validUntil, primaryAt, primaryUntil, verified.Add(-100*time.Millisecond)) {
		t.Fatal("app clock trailing the database verification by 100ms denied")
	}
	if completionFreshAt(spec, verified, validUntil, primaryAt, primaryUntil, verified.Add(-(identity.MaximumStampLead + time.Second))) {
		t.Fatal("verification beyond the maximum lead admitted")
	}
	if completionFreshAt(spec, verified, validUntil, primaryAt, primaryUntil, validUntil) {
		t.Fatal("expired continuation admitted")
	}
}
