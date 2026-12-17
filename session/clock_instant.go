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
// judges a stored session. OTP, magic-link, OAuth and TOTP-MFA sign-ins
// stamp IssuedAt, LastActivityAt or the authentication time on the database
// clock, which may lead the reading host; password and One Tap sign-ins use
// the application clock. A stamp more than
// identity.MaximumStampLead ahead returns ErrInvalidTime.
func sessionInstant(s Session, now time.Time, extra ...time.Time) (time.Time, error) {
	if s.state == nil {
		return time.Time{}, ErrInvalidSession
	}
	p := s.state.spec
	return lifetimeInstant(now, append([]time.Time{p.IssuedAt, p.LastActivityAt, s.authenticatedAt()}, extra...)...)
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

// DeadlineInstant returns the instant at which a check reading now judges
// this session: identity.DeadlineInstant over its IssuedAt, LastActivityAt
// and authentication time, plus any further stamps in extra such as an MFA
// VerifiedAt. Sign-ins stamp those on the application or the database
// clock, so a caller judging the session on either clock calls
// s.Lifetime(at) with the returned instant instead of now. A stamp more than
// identity.MaximumStampLead ahead of now, or an invalid time, returns
// ErrInvalidTime; a zero Session returns ErrInvalidSession.
func (s Session) DeadlineInstant(now time.Time, extra ...time.Time) (time.Time, error) {
	return sessionInstant(s, now, extra...)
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

// DeadlineInstant returns the instant at which a check reading now judges
// this pre-auth flow: identity.DeadlineInstant over its IssuedAt, plus any
// further stamps in extra such as a risk admission scope. The issuer stamps
// IssuedAt on its own clock and checks not-before there, so a check on
// another clock decides only ExpiresAt, at the returned instant. A stamp
// more than identity.MaximumStampLead ahead of now, an invalid time or a zero
// flow returns ErrPreAuthDenied.
func (p PreAuthTransaction) DeadlineInstant(now time.Time, extra ...time.Time) (time.Time, error) {
	if p.state == nil {
		return time.Time{}, ErrPreAuthDenied
	}
	at, err := lifetimeInstant(now, append([]time.Time{p.state.spec.Binding.IssuedAt}, extra...)...)
	if err != nil {
		return time.Time{}, ErrPreAuthDenied
	}
	return at, nil
}

// RecordLifetime evaluates the session's stored lifetime at its own latest
// stamp, as storage does to derive the persisted expiry. Sign-ins stamp
// IssuedAt, LastActivityAt and the authentication time on either clock, so
// an MFA record's primary authentication may lead LastActivityAt; the
// record is judged at Session.DeadlineInstant(LastActivityAt) instead of at
// LastActivityAt, which would order those stamps across clocks.
//
// The judging instant does not extend the stored expiry. AbsoluteExpiresAt
// is IssuedAt plus the absolute TTL and ExpiresAt the earlier of that and
// LastActivityAt plus the idle TTL; neither depends on the instant. The
// instant only decides whether the record is already expired, and it is at
// most identity.MaximumStampLead after LastActivityAt, so the only effect
// of the lead is that a record expiring within that bound is refused.
func (s Session) RecordLifetime() (Lifetime, error) {
	if s.state == nil {
		return Lifetime{}, ErrInvalidSession
	}
	at, err := sessionInstant(s, s.state.spec.LastActivityAt)
	if err != nil {
		return Lifetime{}, err
	}
	return s.Lifetime(at)
}
