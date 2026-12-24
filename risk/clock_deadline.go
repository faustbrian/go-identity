package risk

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// evidenceRecordCeiling bounds an issued phone evidence record's lifetime,
// ExpiresAt minus IssuedAt. The expiry derives from the application clock
// (at most two minutes after preparation) while IssuedAt is database time, so
// the two-minute ceiling admits identity.MaximumStampLead, as every ceiling
// across clocks does. CAPTCHA records use their configured Lifetime plus the
// same lead.
const evidenceRecordCeiling = 2*time.Minute + identity.MaximumStampLead

// captchaRecordLead is the lead a CAPTCHA record's configured Lifetime ceiling
// admits.
const captchaRecordLead = identity.MaximumStampLead

// judgedAt returns the instant at which a check that reads now judges the
// deadlines of facts another clock stamped. Each not-before check compares a
// time with the clock that stamped it, so now never orders those stamps; a
// stamp more than identity.MaximumStampLead ahead of now, or a zero time,
// reports false. See identity.DeadlineInstant.
func judgedAt(now time.Time, stamps ...time.Time) (time.Time, bool) {
	at, err := identity.DeadlineInstant(now, stamps...)
	return at, err == nil
}

// counterEvidenceLive judges a prepared counter command's exclusive evidence
// interval at primary time. PreparedAt may come from the application clock
// while primaryTime is database time, so PreparedAt is not ordered against
// primaryTime beyond identity.MaximumStampLead; expiry is judged at the later
// of the two.
func counterEvidenceLive(primaryTime time.Time, b CounterBinding, ttl time.Duration) bool {
	at, ok := judgedAt(primaryTime, b.PreparedAt)
	return ok && at.Before(b.PreparedAt.Add(ttl))
}

// issuedAfterPreparation orders a later stamp against an earlier one that
// another clock may have written, such as a database IssuedAt after an
// application preparedAt, or an application CheckedAt after a database
// IssuedAt: the earlier stamp may lead the later one by at most
// identity.MaximumStampLead.
func issuedAfterPreparation(later, earlier time.Time) bool {
	_, ok := judgedAt(later, earlier)
	return ok
}
