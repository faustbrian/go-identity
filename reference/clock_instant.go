package reference

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// continuationInstant returns the instant at which an MFA sign-in step that
// read now judges a continuation, and whether the continuation is current.
// now is database time inside kernel work and application time in admission
// checks. issuedAt and the stamps in more come from the application clock
// (password-primary continuation, pre-auth flow) or the database clock
// (magic-link continuation, native OTP send), so the step is judged at
// identity.DeadlineInstant(now, issuedAt, more...): a stamp up to
// identity.MaximumStampLead ahead of now is admitted, a stamp further ahead
// is refused, and both deadlines are judged at the returned instant.
func continuationInstant(now, issuedAt, expiresAt, primaryExpiresAt time.Time, more ...time.Time) (time.Time, bool) {
	at, err := identity.DeadlineInstant(now, append([]time.Time{issuedAt}, more...)...)
	if err != nil || !at.Before(expiresAt) || !at.Before(primaryExpiresAt) {
		return time.Time{}, false
	}
	return at, true
}

// preAuthInstant returns the instant at which a step that read now checks a
// pre-auth flow the application clock stamped at issuedAt. now may be database
// time; the flow's own expiry is checked by PreAuthTransaction.Check at the
// returned instant.
func preAuthInstant(now, issuedAt time.Time) (time.Time, bool) {
	at, err := identity.DeadlineInstant(now, issuedAt)
	return at, err == nil
}
