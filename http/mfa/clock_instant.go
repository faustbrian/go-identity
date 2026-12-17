package mfahttp

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// completionFreshAt reports whether a just-completed MFA session is still
// current when read again at the application instant at. TOTP and
// recovery-code completion stamp IssuedAt and VerifiedAt on the database
// clock, which may lead this host, while the primary is stamped by its own
// sign-in. The session is judged at identity.DeadlineInstant(at, stamps...):
// a stamp up to identity.MaximumStampLead ahead is admitted, a stamp further
// ahead is refused, and every deadline is judged at the later instant.
func completionFreshAt(spec session.SessionSpec, verifiedAt, validUntil, primaryAt, primaryUntil, at time.Time) bool {
	judged, err := identity.DeadlineInstant(at, spec.IssuedAt, spec.LastActivityAt, verifiedAt, primaryAt)
	if err != nil || !judged.Before(validUntil) || !judged.Before(primaryUntil) {
		return false
	}
	_, err = spec.Remember.Evaluate(judged, spec.IssuedAt, spec.LastActivityAt, primaryAt)
	return err == nil
}
