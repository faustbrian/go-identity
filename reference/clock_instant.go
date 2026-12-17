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
	if err != nil || !continuationCurrent(at, expiresAt, primaryExpiresAt) {
		return time.Time{}, false
	}
	return at, true
}

// continuationCurrent judges a continuation's deadlines at an instant that
// one DeadlineInstant call over the original reading produced.
func continuationCurrent(at, expiresAt, primaryExpiresAt time.Time) bool {
	return at.Before(expiresAt) && at.Before(primaryExpiresAt)
}
