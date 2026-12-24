package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// evidenceRecordCeiling bounds an issued phone or CAPTCHA evidence record's
// lifetime, expires_at minus issued_at. issued_at is database time and the
// expiry derives from the application clock, so the two-minute ceiling admits
// identity.MaximumStampLead. IssuedEvidenceClockLeadMigrationSource and
// CaptchaIssuedEvidenceClockLeadMigrationSource move the table CHECKs to the
// same bound.
const evidenceRecordCeiling = 2*time.Minute + identity.MaximumStampLead

// preparedBy reports whether a preparation time the application clock stamped
// (risk.CounterCoordinator, the captcha issuer) is consistent with a database
// instant: a counter charge's observed_at, the velocity journal's
// clock_timestamp() or captcha evidence's issued_at. Each not-before check
// compares a time with the clock that stamped it, so only a preparation time
// more than identity.MaximumStampLead ahead of the database instant is refused
// (identity.DeadlineInstant), never one that leads it by ordinary skew.
func preparedBy(database, prepared time.Time) bool {
	_, err := identity.DeadlineInstant(database, prepared)
	return err == nil
}
