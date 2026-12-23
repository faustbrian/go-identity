package identity

import (
	"errors"
	"time"
)

// MaximumStampLead bounds how far an application-clock stamp may lead the
// database clock before a database-time check refuses the record. It allows
// ordinary skew between application hosts and PostgreSQL while still failing
// closed when a clock is grossly wrong or a stamp was written in the future.
const MaximumStampLead = 5 * time.Second

var (
	// ErrStampAhead reports a stamp that leads database time by more than
	// MaximumStampLead.
	ErrStampAhead = errors.New("identity: stamp ahead of database time")
	// ErrInvalidDeadlineTime reports a zero database time or stamp.
	ErrInvalidDeadlineTime = errors.New("identity: invalid deadline time")
)

// DeadlineInstant returns the instant at which a check on database time
// judges the deadlines of a record whose times the application clock
// stamped. Each not-before check compares a time with the clock that stamped
// it, and deadlines stay on database time.
//
// Database time therefore cannot order the stamps: the stamping clock checks
// them before the record commits. Every deadline such a record carries lies
// after its stamps, so while the database clock trails the latest stamp no
// deadline has passed on database time either. Judging at that stamp reaches
// the database-time deadline decision without ordering the two clocks, and
// judging at a later instant than database time can only deny more, never
// admit a record past a database-time deadline.
//
// A stamp that leads database time by more than MaximumStampLead returns
// ErrStampAhead, so gross skew and future stamps fail closed. A zero
// database time or stamp returns ErrInvalidDeadlineTime.
func DeadlineInstant(database time.Time, stamps ...time.Time) (time.Time, error) {
	if database.IsZero() {
		return time.Time{}, ErrInvalidDeadlineTime
	}
	at := database
	for _, stamp := range stamps {
		if stamp.IsZero() {
			return time.Time{}, ErrInvalidDeadlineTime
		}
		if stamp.Sub(database) > MaximumStampLead {
			return time.Time{}, ErrStampAhead
		}
		if at.Before(stamp) {
			at = stamp
		}
	}
	return at, nil
}
