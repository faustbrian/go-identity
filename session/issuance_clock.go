package session

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// databaseStamped reports whether this issuer's sessions are stamped on
// database time while the issuer judges them on its application clock, and
// the issuer applies identity.MaximumStampLead to them. OTP, magic-link
// sign-in, anonymous and OAuth code-flow services read clock_timestamp()
// before they prepare the session.
//
// Password, One Tap, email-verification, trusted-device and enterprise SSO
// sessions are stamped on the issuer's application clock and keep their exact
// not-before checks. MFA completion is not covered: TOTP and recovery-code
// completion stamp on database time, while password plus OTP completion
// stamps on the application clock. Anonymous upgrade also stamps on database
// time and is not covered. Passkey sessions are stamped by their consumer.
func (s *SessionIssuer) databaseStamped() bool {
	return s.otp || s.magicLink && !s.verification || s.anonymous || s.oauth == oauthCodeIssuance
}

// issuanceInstant returns the instant at which the issuer judges record when
// its application clock reads now. For a database-stamped profile that is
// identity.DeadlineInstant over the record's IssuedAt, LastActivityAt and
// authentication time: a stamp up to identity.MaximumStampLead ahead of now
// is admitted, and every deadline is still judged no earlier than now. Any
// other profile is judged at now. Every failure returns ErrInvalidIssuance.
func (s *SessionIssuer) issuanceInstant(record Session, now time.Time) (time.Time, error) {
	if !s.databaseStamped() {
		return now, nil
	}
	spec, err := record.Bindings()
	if err != nil {
		return time.Time{}, ErrInvalidIssuance
	}
	at, err := identity.DeadlineInstant(now, spec.IssuedAt, spec.LastActivityAt, record.authenticatedAt())
	if err != nil {
		return time.Time{}, ErrInvalidIssuance
	}
	return at, nil
}

// validateIssuanceAcrossClocks runs validate on record at the issuer's
// judging instant for now.
func (s *SessionIssuer) validateIssuanceAcrossClocks(record Session, now time.Time, validate func(Session, time.Time) error) error {
	at, err := s.issuanceInstant(record, now)
	if err != nil {
		return err
	}
	return validate(record, at)
}
