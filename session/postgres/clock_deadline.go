package postgres

import "time"

// databaseDeadlineInstant returns the instant at which a database-time check
// judges a record that an application clock stamped. Each not-before check
// compares a time with the clock that stamped it, and deadlines stay on
// database time.
//
// Database time therefore cannot order the stamp: the stamping clock checks
// it before the record commits. Every deadline such a record carries lies
// after its stamp, so while the database clock trails the stamp no deadline
// has passed on database time either. Judging at the stamp then reaches the
// database-time deadline decision without ordering the two clocks. Judging
// at a later instant than database time can only deny more, never admit a
// record past a database-time deadline.
func databaseDeadlineInstant(database, stamped time.Time) time.Time {
	if database.Before(stamped) {
		return stamped
	}
	return database
}
