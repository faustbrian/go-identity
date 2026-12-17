package session_test

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// TestGetJudgesDatabaseStampedSessionOnTheApplicationClock covers the
// session lookup on authenticated requests (SessionService.get) and
// GetResult.ValidateAt: an OTP sign-in stamps IssuedAt on the database clock,
// which may lead the application clock that reads the session.
func TestGetJudgesDatabaseStampedSessionOnTheApplicationClock(t *testing.T) {
	for name, lag := range map[string]time.Duration{"100ms": 100 * time.Millisecond, "beyond lead": identity.MaximumStampLead + time.Second} {
		t.Run(name, func(t *testing.T) {
			service, request, clock, observed, _, _ := validationFixture(t)
			s, p := otpSession(t)
			base, _ := observed.Session.Bindings()
			s.Lookup = base.Lookup
			metadata, _ := session.NewOTPAuthentication(p)
			record, err := session.NewSessionWithOTP(s, metadata)
			if err != nil {
				t.Fatal(err)
			}
			clock.now = s.IssuedAt.Add(-lag)
			observed.Session, observed.ReadStartedAt, observed.ValidUntil = record, clock.now, clock.now.Add(20*time.Second)
			got, err := service.Get(context.Background(), request)
			if lag > identity.MaximumStampLead {
				if err != nil || got.Authenticated {
					t.Fatal("session stamped beyond the maximum lead admitted", err)
				}
				return
			}
			if err != nil || !got.Authenticated {
				t.Fatal("app clock trailing the database stamp by 100ms denied", err)
			}
			if err := got.ValidateAt(clock.now); err != nil {
				t.Fatal("admitted session failed validation at the same app instant", err)
			}
			if err := got.ValidateAt(got.ValidUntil()); err == nil {
				t.Fatal("admission validated at its deadline")
			}
		})
	}
}
