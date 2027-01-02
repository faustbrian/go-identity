package otphttp

import (
	"time"

	"github.com/faustbrian/go-identity/session"
)

// issuedSessionCurrent reports whether an OTP session just issued is current
// on this host's application clock. The sign-in stamps the session and its
// authentication on the database clock, which may lead this host, so the
// session is judged at record.DeadlineInstant(now): a stamp up to
// identity.MaximumStampLead ahead is admitted, a stamp further ahead is
// refused, and the authentication deadline, the absolute lifetime and the
// remember policy are judged at the returned instant, which delivery also
// uses for the cookie's remaining lifetime.
func issuedSessionCurrent(record session.Session, validUntil, now time.Time) (time.Time, bool) {
	spec, err := record.Bindings()
	if err != nil {
		return time.Time{}, false
	}
	at, err := record.DeadlineInstant(now)
	if err != nil || !at.Before(validUntil) {
		return time.Time{}, false
	}
	if !at.Before(spec.IssuedAt.Add(spec.Remember.AbsoluteTTL())) {
		return time.Time{}, false
	}
	if _, err = record.Lifetime(at); err != nil {
		return time.Time{}, false
	}
	return at, true
}
