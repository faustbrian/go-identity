package magiclinkhttp

import (
	"time"

	"github.com/faustbrian/go-identity/session"
)

// issuedSessionCurrent reports whether a magic-link session just issued is current on this
// host's application clock. The sign-in stamps the session and its
// authentication on the database clock, which may lead this host, so the
// session is judged at record.DeadlineInstant(now): a stamp up to
// identity.MaximumStampLead ahead is admitted, a stamp further ahead is
// refused, and the authentication deadline and the session lifetime are
// judged at the returned instant.
func issuedSessionCurrent(record session.Session, validUntil, now time.Time) bool {
	at, err := record.DeadlineInstant(now)
	if err != nil || !at.Before(validUntil) {
		return false
	}
	_, err = record.Lifetime(at)
	return err == nil
}
