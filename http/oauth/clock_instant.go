package oauthhttp

import (
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/session"
)

// issuedSessionCurrent reports whether a social OAuth or One Tap session and
// its session-issue proof are current on this host's application clock. The
// callback stamps the session and the proof on the database clock, which may
// lead this host, so both are judged at record.DeadlineInstant(now): a stamp
// up to identity.MaximumStampLead ahead is admitted, a stamp further ahead is
// refused, and the deadlines are judged at the later instant.
func issuedSessionCurrent(record session.Session, proof auth.Proof, use auth.ProofUse, now time.Time) bool {
	at, err := record.DeadlineInstant(now)
	if err != nil {
		return false
	}
	if _, err := record.Lifetime(at); err != nil {
		return false
	}
	use.Now = at
	return proof.Validate(use) == nil
}
