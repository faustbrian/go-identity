package identity

import (
	"errors"
	"time"

	"github.com/faustbrian/go-capability/v2"
)

// MaximumStampLead bounds how far a stamp written by one clock may lead the
// judging clock before a check refuses the record. It allows ordinary skew
// between application hosts and PostgreSQL while still failing closed when a
// clock is grossly wrong or a stamp was written in the future. It is a fixed
// bound, not a measured or configurable skew.
const MaximumStampLead = 5 * time.Second

var (
	// ErrStampAhead reports a stamp that leads the judging clock by more than
	// MaximumStampLead.
	ErrStampAhead = errors.New("identity: stamp ahead of the judging clock")
	// ErrInvalidDeadlineTime reports a zero judging time or stamp.
	ErrInvalidDeadlineTime = errors.New("identity: invalid deadline time")
)

// DeadlineInstant returns the instant at which a check reading now on the
// judging clock decides the deadlines of a record whose times another clock
// may have stamped: the application clock when the check reads database
// time, or the database clock when it reads the application clock. Each
// not-before check compares a time with the clock that stamped it, and each
// deadline is judged on the clock the check reads.
//
// The judging clock therefore cannot order the stamps: the stamping clock
// checks them when it writes the record. The caller must ensure that every
// deadline the record carries lies after its stamps; DeadlineInstant cannot
// check that. Given it, while the judging clock trails the latest stamp
// no deadline has passed on the judging clock either. Judging at that stamp
// reaches the judging clock's deadline decision without ordering the two
// clocks, and judging at a later instant than now can only deny more, never
// admit a record past a deadline on the judging clock.
//
// A stamp that leads now by more than MaximumStampLead returns
// ErrStampAhead, so gross skew and future stamps fail closed. A zero now or
// stamp returns ErrInvalidDeadlineTime.
func DeadlineInstant(now time.Time, stamps ...time.Time) (time.Time, error) {
	if now.IsZero() {
		return time.Time{}, ErrInvalidDeadlineTime
	}
	at := now
	for _, stamp := range stamps {
		if stamp.IsZero() {
			return time.Time{}, ErrInvalidDeadlineTime
		}
		if stamp.Sub(now) > MaximumStampLead {
			return time.Time{}, ErrStampAhead
		}
		if at.Before(stamp) {
			at = stamp
		}
	}
	return at, nil
}

// proofPayloadCurrent reports whether a proof capability payload is current
// at now under maximum age. The issuer stamps IssuedAt and NotBefore on its
// own clock, often database time, while now is the service clock, so the
// payload is judged at DeadlineInstant(now, IssuedAt, NotBefore), a zero
// NotBefore omitted as before: the stamps
// may lead now by MaximumStampLead, and expiry and age are never judged
// before now.
func proofPayloadCurrent(now time.Time, p capability.Payload, maximumAge time.Duration) bool {
	stamps := []time.Time{p.IssuedAt}
	if !p.NotBefore.IsZero() {
		stamps = append(stamps, p.NotBefore)
	}
	at, err := DeadlineInstant(now, stamps...)
	if err != nil {
		return false
	}
	return at.Before(p.ExpiresAt) && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= maximumAge && at.Sub(p.IssuedAt) < maximumAge
}
