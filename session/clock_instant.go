package session

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// lifetimeInstant returns the instant at which a check reading now judges
// stamps that either the application or the database clock wrote. It is
// identity.DeadlineInstant with this package's timeline error: a zero or
// out-of-range time, or a stamp more than identity.MaximumStampLead ahead of
// now, returns ErrInvalidTime.
func lifetimeInstant(now time.Time, stamps ...time.Time) (time.Time, error) {
	if !validTime(now) {
		return time.Time{}, ErrInvalidTime
	}
	for _, stamp := range stamps {
		if !validTime(stamp) {
			return time.Time{}, ErrInvalidTime
		}
	}
	at, err := identity.DeadlineInstant(now, stamps...)
	if err != nil {
		return time.Time{}, ErrInvalidTime
	}
	return at, nil
}

// sessionInstant returns the instant at which a read on the application clock
// judges a stored session. OTP, magic-link, OAuth, One Tap and TOTP-MFA
// sign-ins stamp IssuedAt, LastActivityAt or the authentication time on the
// database clock, which may lead the reading host. A stamp more than
// identity.MaximumStampLead ahead returns ErrInvalidTime.
func sessionInstant(s Session, now time.Time) (time.Time, error) {
	if s.state == nil {
		return time.Time{}, ErrInvalidSession
	}
	p := s.state.spec
	return lifetimeInstant(now, p.IssuedAt, p.LastActivityAt, s.authenticatedAt())
}

// issuanceInstant judges a prospective or issued session on the issuer's
// application clock. Its IssuedAt, LastActivityAt and authentication time,
// plus any method stamp in extra, may come from the database clock. Every
// failure returns ErrInvalidIssuance, as the issuance validators did for a
// stamp after now.
func issuanceInstant(record Session, now time.Time, extra ...time.Time) (time.Time, error) {
	spec, err := record.Bindings()
	if err != nil {
		return time.Time{}, ErrInvalidIssuance
	}
	stamps := append([]time.Time{spec.IssuedAt, spec.LastActivityAt, record.authenticatedAt()}, extra...)
	at, err := lifetimeInstant(now, stamps...)
	if err != nil {
		return time.Time{}, ErrInvalidIssuance
	}
	return at, nil
}

// DeadlineInstant returns the instant at which a check that read now judges
// this session: identity.DeadlineInstant over its IssuedAt, LastActivityAt
// and authentication time. Sign-ins stamp those on the application or the
// database clock, so a caller reading the application clock calls
// s.Lifetime(at) with the returned instant instead of now. A stamp more than
// identity.MaximumStampLead ahead of now, or an invalid time, returns
// ErrInvalidTime; a zero Session returns ErrInvalidSession.
func (s Session) DeadlineInstant(now time.Time) (time.Time, error) {
	return sessionInstant(s, now)
}

// lifetimeAcrossClocks evaluates the session at s.DeadlineInstant(now). It is
// the call-site form for reads after Get on the authenticated-request path,
// where Get already admitted a database stamp leading this host.
func (s Session) lifetimeAcrossClocks(now time.Time) (Lifetime, error) {
	at, err := sessionInstant(s, now)
	if err != nil {
		return Lifetime{}, err
	}
	return s.Lifetime(at)
}
