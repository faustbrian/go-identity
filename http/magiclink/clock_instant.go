package magiclinkhttp

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// signinSessionCurrent reports whether a just-issued magic-link session is current
// on this host's application clock. Magic-link consumption stamps IssuedAt,
// LastActivityAt and AuthenticatedAt on the database clock, which may lead
// this host, so the session is judged at identity.DeadlineInstant(now,
// stamps...): a stamp up to identity.MaximumStampLead ahead is admitted, a
// stamp further ahead is refused, and every deadline is judged at the later
// instant.
func signinSessionCurrent(spec session.SessionSpec, authenticatedAt, validUntil, now time.Time) bool {
	at, err := identity.DeadlineInstant(now, spec.IssuedAt, spec.LastActivityAt, authenticatedAt)
	if err != nil || !at.Before(spec.IssuedAt.Add(spec.Remember.AbsoluteTTL())) || !at.Before(validUntil) {
		return false
	}
	_, err = spec.Remember.Evaluate(at, spec.IssuedAt, spec.LastActivityAt, authenticatedAt)
	return err == nil
}
