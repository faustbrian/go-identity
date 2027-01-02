// Package session owns shared session lifetime and transport policy. Durable
// session issuance and authentication are separate from these policy values.
package session

import (
	"errors"
	"time"
)

var (
	// ErrInvalidPolicy means configuration, choice or an uninitialized policy
	// cannot safely determine session behavior. It contains no request data.
	ErrInvalidPolicy = errors.New("session: invalid policy")
	// ErrInvalidTime means the supplied authoritative timeline is inconsistent.
	ErrInvalidTime = errors.New("session: invalid timeline")
	// ErrExpired means a session or transport lifetime has ended.
	ErrExpired = errors.New("session: expired")
)

// RememberChoice distinguishes omitted input from both explicit choices.
// Continuations carry RememberPolicy, never this unresolved input.
type RememberChoice uint8

const (
	// RememberDefault resolves through LifetimeConfig.Default exactly once.
	RememberDefault RememberChoice = iota
	// BrowserSession omits cookie persistence and caps authority at 24 hours.
	// Browser restoration can retain session cookies; server expiry still applies.
	BrowserSession
	// PersistentSession permits a persistent cookie bounded by session expiry.
	PersistentSession
)

// LifetimeConfig is explicit deployment policy, not a package default. All
// fields are required. AbsoluteTTL is 15 minutes..30 days, IdleTTL is 5
// minutes..AbsoluteTTL, RefreshAfter is 1 minute..IdleTTL and FreshFor is 15
// minutes..24 hours. Sensitive-operation freshness is a separate stricter gate.
type LifetimeConfig struct {
	Default      RememberChoice
	AbsoluteTTL  time.Duration
	IdleTTL      time.Duration
	RefreshAfter time.Duration
	FreshFor     time.Duration
}

// RememberPolicy is an immutable resolved choice and lifetime policy, safe to
// copy across authentication continuations and concurrent callers. Zero is
// invalid. It is configuration, not authenticated proof or session authority.
type RememberPolicy struct {
	choice                         RememberChoice
	absolute, idle, refresh, fresh time.Duration
}

// RememberPolicySpec is the complete non-secret resolved policy projection for
// trusted persistence and authentication continuations. Durations retain their
// exact nanosecond precision. Choice must be explicit; no deployment default
// belongs in a stored policy. This value supplies no authentication authority.
type RememberPolicySpec struct {
	Choice       RememberChoice
	AbsoluteTTL  time.Duration
	IdleTTL      time.Duration
	RefreshAfter time.Duration
	FreshFor     time.Duration
}

// NewRememberPolicy reconstructs a previously resolved policy. Invalid bounds,
// omitted choices and values requiring browser/lifetime clamping return
// ErrInvalidPolicy rather than silently changing the stored policy. Call
// ResolveRememberPolicy only for new choices using deployment configuration.
// Reconstruction performs no IO and does not renew any timestamp or authority.
func NewRememberPolicy(s RememberPolicySpec) (RememberPolicy, error) {
	p, err := ResolveRememberPolicy(s.Choice, LifetimeConfig{
		Default: s.Choice, AbsoluteTTL: s.AbsoluteTTL, IdleTTL: s.IdleTTL,
		RefreshAfter: s.RefreshAfter, FreshFor: s.FreshFor,
	})
	if err != nil || p.absolute != s.AbsoluteTTL || p.idle != s.IdleTTL || p.refresh != s.RefreshAfter || p.fresh != s.FreshFor {
		return RememberPolicy{}, ErrInvalidPolicy
	}
	return p, nil
}

// Bindings returns an owned complete scalar projection without choosing a new
// default or extending limits. A zero policy returns ErrInvalidPolicy. The
// projection is configuration, not proof of a live or authorized session.
func (p RememberPolicy) Bindings() (RememberPolicySpec, error) {
	if !explicit(p.choice) {
		return RememberPolicySpec{}, ErrInvalidPolicy
	}
	return RememberPolicySpec{Choice: p.choice, AbsoluteTTL: p.absolute,
		IdleTTL: p.idle, RefreshAfter: p.refresh, FreshFor: p.fresh}, nil
}

// ResolveRememberPolicy resolves omitted input once. A browser choice cannot
// be upgraded by a later continuation: retain the returned value unchanged.
// Invalid configuration fails even for explicit choices. No callbacks or IO run.
func ResolveRememberPolicy(choice RememberChoice, c LifetimeConfig) (RememberPolicy, error) {
	if !explicit(c.Default) || c.AbsoluteTTL < 15*time.Minute || c.AbsoluteTTL > 30*24*time.Hour || c.IdleTTL < 5*time.Minute || c.IdleTTL > c.AbsoluteTTL || c.RefreshAfter < time.Minute || c.RefreshAfter > c.IdleTTL || c.FreshFor < 15*time.Minute || c.FreshFor > 24*time.Hour {
		return RememberPolicy{}, ErrInvalidPolicy
	}
	if choice == RememberDefault {
		choice = c.Default
	}
	if !explicit(choice) {
		return RememberPolicy{}, ErrInvalidPolicy
	}
	abs := c.AbsoluteTTL
	if choice == BrowserSession {
		abs = min(abs, 24*time.Hour)
	}
	idle := min(c.IdleTTL, abs)
	return RememberPolicy{choice: choice, absolute: abs, idle: idle, refresh: min(c.RefreshAfter, idle), fresh: min(c.FreshFor, abs)}, nil
}

func explicit(c RememberChoice) bool { return c == BrowserSession || c == PersistentSession }

// Choice returns the resolved explicit choice; zero returns RememberDefault.
func (p RememberPolicy) Choice() RememberChoice { return p.choice }

// AbsoluteTTL returns the immutable lifetime cap; zero returns zero.
func (p RememberPolicy) AbsoluteTTL() time.Duration { return p.absolute }

// Lifetime is a read-only calculation, not authoritative validity evidence.
// Revocation and all authority versions must still be checked by the session
// owner. RefreshDue is advisory: it does not authorize refresh or token rotation.
type Lifetime struct {
	AbsoluteExpiresAt time.Time
	ExpiresAt         time.Time
	RefreshDue        bool
	Fresh             bool
}

// Evaluate computes expiry at authoritative now. issuedAt is original family
// issuance, lastActivity is an authoritative accepted-use timestamp and
// authenticatedAt is the original completed authentication/reauthentication.
// It may precede issuance: resetting it to issuance would renew proof freshness.
// Activity/rotation never resets issuedAt or authenticatedAt.
// Future, pre-issuance activity, zero and out-of-range times fail closed; equality with
// expiry is expired and equality with freshness end is not fresh. No skew is
// silently granted. Evaluate neither reads nor mutates a store.
func (p RememberPolicy) Evaluate(now, issuedAt, lastActivity, authenticatedAt time.Time) (Lifetime, error) {
	if !explicit(p.choice) {
		return Lifetime{}, ErrInvalidPolicy
	}
	if !validTime(now) || !validTime(issuedAt) || !validTime(lastActivity) || !validTime(authenticatedAt) || issuedAt.After(now) || lastActivity.Before(issuedAt) || lastActivity.After(now) || authenticatedAt.After(now) {
		return Lifetime{}, ErrInvalidTime
	}
	abs := issuedAt.Add(p.absolute)
	idle := lastActivity.Add(p.idle)
	if !validTime(abs) || !validTime(idle) {
		return Lifetime{}, ErrInvalidTime
	}
	expires := abs
	if idle.Before(expires) {
		expires = idle
	}
	if !now.Before(expires) {
		return Lifetime{}, ErrExpired
	}
	return Lifetime{AbsoluteExpiresAt: abs, ExpiresAt: expires, RefreshDue: !now.Before(lastActivity.Add(p.refresh)), Fresh: now.Before(authenticatedAt.Add(p.fresh))}, nil
}

// validTime checks the UTC year: times leave this package as UTC cookie
// dates and JSON, which have no five-digit or negative year, so a value
// inside 1 through 9999 only in its own zone is invalid.
func validTime(t time.Time) bool {
	u := t.UTC()
	return !t.IsZero() && u.Year() >= 1 && u.Year() <= 9999
}
