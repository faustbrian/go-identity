package sessionhttp

import (
	"time"

	"github.com/faustbrian/go-identity/session"
)

// lifetimeAcrossClocks evaluates a session read after Get on this host's
// application clock. OTP, magic-link, OAuth, One Tap and TOTP-MFA sign-ins
// stamp IssuedAt, LastActivityAt or the authentication time on the database
// clock, which may lead this host; Get admitted such a session at
// record.DeadlineInstant(now), so each later read judges it at the same
// instant. A stamp more than identity.MaximumStampLead ahead is refused.
func lifetimeAcrossClocks(record session.Session, now time.Time) (session.Lifetime, error) {
	at, err := record.DeadlineInstant(now)
	if err != nil {
		return session.Lifetime{}, err
	}
	return record.Lifetime(at)
}
