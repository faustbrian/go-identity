package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// preAuthDeadlineInstant returns the instant at which a check reading now
// judges a pre-auth flow and the further stamps it carries, such as a browser
// read start: identity.DeadlineInstant over the flow's IssuedAt and stamps.
// The issuer stamped IssuedAt on its own clock and checked it there, so a
// check on another clock decides only the deadlines, at the returned instant.
// A stamp more than identity.MaximumStampLead ahead of now, or an invalid
// time, is a ForbiddenError.
func preAuthDeadlineInstant(binding session.PreAuthBinding, now time.Time, stamps ...time.Time) (time.Time, error) {
	at, err := identity.DeadlineInstant(now, append([]time.Time{binding.IssuedAt}, stamps...)...)
	if err != nil {
		return time.Time{}, identity.ForbiddenError{}
	}
	return at, nil
}
