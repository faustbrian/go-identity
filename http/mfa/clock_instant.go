package mfahttp

import (
	"time"

	"github.com/faustbrian/go-identity/session"
)

// completionFreshAt reports whether a just-completed MFA session is still
// current when read again at the application instant at. TOTP and
// recovery-code completion stamp IssuedAt and VerifiedAt on the database
// clock, which may lead this host, so the session is judged at
// record.DeadlineInstant(at), which NewSession keeps at or after VerifiedAt
// (VerifiedAt never follows IssuedAt): a stamp up to
// identity.MaximumStampLead ahead is admitted, a stamp further ahead is
// refused, and the continuation, primary and session deadlines are judged at
// the returned instant.
func completionFreshAt(record session.Session, validUntil, primaryUntil, at time.Time) bool {
	judged, err := record.DeadlineInstant(at)
	if err != nil || !judged.Before(validUntil) || !judged.Before(primaryUntil) {
		return false
	}
	_, err = record.Lifetime(judged)
	return err == nil
}
