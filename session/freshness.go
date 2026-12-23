package session

import (
	"context"
	"time"
)

// FreshnessPolicy selects a maximum original authentication age for sensitive
// operations. Zero is invalid. The session's stored freshness limit still wins
// when stricter; this policy cannot upgrade remembered or trusted-device login.
// Immutable values may be shared concurrently.
type FreshnessPolicy struct{ maximumAge time.Duration }

// NewFreshnessPolicy selects an explicit positive duration, at most 24 hours
// (the shared LifetimeConfig freshness ceiling). Shorter operation-specific
// windows may be stricter than RememberPolicy's fifteen-minute minimum.
func NewFreshnessPolicy(maximumAge time.Duration) (FreshnessPolicy, error) {
	if maximumAge <= 0 || maximumAge > 24*time.Hour {
		return FreshnessPolicy{}, ErrInvalidPolicy
	}
	return FreshnessPolicy{maximumAge: maximumAge}, nil
}

// RequireFresh reads current primary authority through Get and requires original
// authentication strictly within both the stored and selected freshness windows.
// It bypasses secondary admission caches and never updates activity, rotates a
// token, or renews authentication. Equality denies. The returned GetResult keeps
// its original custody/deadline and remains authentication, not authorization;
// mutations must still check freshness and current policy at their own commit.
// Every denial returns a zero result. Dependencies and cancellation obey Get.
func (s *SessionService) RequireFresh(ctx context.Context, request GetRequest, policy FreshnessPolicy) (out GetResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = GetResult{}, ErrUnavailable
		}
	}()
	if policy.maximumAge <= 0 {
		return out, ErrInvalidPolicy
	}
	caller, err := s.Get(ctx, request)
	if err != nil {
		return out, err
	}
	if !caller.Authenticated {
		return out, ErrUnauthenticated
	}
	now := s.config.Clock.Now()
	if err := caller.ValidateAt(now); err != nil {
		return out, err
	}
	if ctx.Err() != nil {
		return out, sessionReadFailure(ctx)
	}
	// The session may have been stamped on another clock; judge its lifetime
	// and the freshness deadline at its judging instant.
	at, err := caller.Session.DeadlineInstant(now)
	if err != nil {
		return out, ErrUnauthenticated
	}
	lifetime, err := caller.Session.Lifetime(at)
	if err != nil {
		return out, err
	}
	if !lifetime.Fresh || !at.Before(caller.Session.authenticatedAt().Add(policy.maximumAge)) {
		return out, ErrFreshnessRequired
	}
	return caller, nil
}
