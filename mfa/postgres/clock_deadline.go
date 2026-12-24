package mfapostgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// continuationAt returns the instant at which a database-time check judges a
// partial-auth continuation. The sign-in flow that created it stamped
// IssuedAt, with the application clock for password sign-in and database
// time elsewhere. Each not-before check compares a time with the clock that
// stamped it, so database time never orders IssuedAt: an IssuedAt more than
// identity.MaximumStampLead ahead of database time is refused, and the
// absolute expiry is judged at the later instant (identity.DeadlineInstant).
func continuationAt(c mfa.PartialAuthContinuation, database time.Time) (time.Time, error) {
	s, err := c.Bindings()
	if err != nil {
		return time.Time{}, identity.ForbiddenError{}
	}
	at, err := identity.DeadlineInstant(database, s.IssuedAt)
	if err != nil {
		return time.Time{}, identity.ForbiddenError{}
	}
	return at, nil
}

// requirePendingAt is PartialAuthContinuation.RequirePending at database time.
func requirePendingAt(c mfa.PartialAuthContinuation, database time.Time) error {
	at, err := continuationAt(c, database)
	if err != nil {
		return err
	}
	return c.RequirePending(at)
}

// recordAttemptAt is PartialAuthContinuation.RecordAttempt at database time.
func recordAttemptAt(c mfa.PartialAuthContinuation, method string, database time.Time, expectedVersion uint64) (mfa.PartialAuthContinuation, error) {
	at, err := continuationAt(c, database)
	if err != nil {
		return mfa.PartialAuthContinuation{}, err
	}
	return c.RecordAttempt(method, at, expectedVersion)
}

// sessionStampAt returns the instant at which a database-time check judges
// stamps another clock may have written, such as a trusted device's
// issued_at (the issuing session's IssuedAt) or a successor session's
// IssuedAt. Whole sessions go through session.Session.DeadlineInstant. A
// stamp more than
// identity.MaximumStampLead ahead of database time is refused with
// identity.ForbiddenError.
func sessionStampAt(database time.Time, stamps ...time.Time) (time.Time, error) {
	at, err := identity.DeadlineInstant(database, stamps...)
	if err != nil {
		return time.Time{}, identity.ForbiddenError{}
	}
	return at, nil
}

// stampsOrdered reports whether a database stamp, such as a prepared input's
// CreatedAt, follows an application stamp, such as the primary proof's
// IssuedAt, within identity.MaximumStampLead. Two clocks wrote them, so the
// earlier stamp may lead the later by ordinary skew.
func stampsOrdered(later, earlier time.Time) bool {
	_, err := identity.DeadlineInstant(later, earlier)
	return err == nil
}

// evaluateTrustedDeviceAt is TrustedDevicePolicy.Evaluate at database time for
// a device whose originalIssuedAt is the issuing session's application-clock
// IssuedAt.
func evaluateTrustedDeviceAt(policy mfa.TrustedDevicePolicy, database, originalIssuedAt time.Time, device mfa.TrustedDevice) (mfa.TrustedDeviceTiming, error) {
	at, err := sessionStampAt(database, originalIssuedAt)
	if err != nil {
		return mfa.TrustedDeviceTiming{}, err
	}
	return policy.Evaluate(at, originalIssuedAt, device)
}

// trustedDeviceRecordLive judges a trusted-device successor session's check
// window at database time. checkedAt is that session's application-clock
// IssuedAt.
func trustedDeviceRecordLive(database, checkedAt, validUntil time.Time) bool {
	at, err := sessionStampAt(database, checkedAt)
	return err == nil && at.Before(validUntil)
}

// trustedDeviceIssueSessionLive judges the MFA session that asks to remember a
// device at database time. Its stamps come from both clocks: TOTP and
// recovery-code completion stamp IssuedAt, LastActivityAt and the MFA
// VerifiedAt with database time, while the password primary proof's IssuedAt
// is application time. session.Session.DeadlineInstant takes one reading over
// the session's stamps and its authentication time, so either clock may lead
// by up to identity.MaximumStampLead. NewSession keeps VerifiedAt at or before
// IssuedAt, so the judging instant is never before VerifiedAt.
func trustedDeviceIssueSessionLive(record session.Session, m session.MFAAuthenticationSpec, database time.Time) bool {
	at, err := record.DeadlineInstant(database)
	if err != nil {
		return false
	}
	_, err = record.Lifetime(at)
	return err == nil && at.Before(m.ValidUntil)
}
