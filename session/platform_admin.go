package session

import (
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// PlatformAdminMaximumAge is the longest TOTP confirmation age a platform
// administrator admission accepts; deployments may require less.
const PlatformAdminMaximumAge = 15 * time.Minute

// PlatformAdminAdmission holds original password/TOTP cookie custody of a
// control-plane administrator, bound to one platform catalog request intent,
// whose stored synchronizer was checked. Zero is invalid; copies do not renew
// it. It is not platform permission: the native platform owner still decides
// the action and, inside its Work, rechecks the stored session and
// synchronizer and compares the intent with the request it executes.
type PlatformAdminAdmission struct{ state *platformAdminAdmissionState }

type platformAdminAdmissionState struct {
	caller GetResult
	tenant identity.TenantID
	actor  identity.UserID
	csrf   CSRFToken
	intent [32]byte
	bound  time.Duration
}

// PreparePlatformAdmin checks that caller is this service's original
// administrator cookie session on the control-plane tenant under the
// administrator-write profile (a fresh password session with a TOTP
// confirmation), with that confirmation younger than maxAge, which is
// 0 < maxAge <= PlatformAdminMaximumAge, and that token matches its stored
// CSRF synchronizer. intent is the transport's non-zero digest of the exact
// request; the admission is bound to it. The actor is the caller's own user.
// This performs no IO, authorization decision or durable effect.
func (s *SessionService) PreparePlatformAdmin(caller GetResult, controlPlane identity.TenantID, intent [32]byte, token CSRFToken, key CSRFKey, maxAge time.Duration) (out PlatformAdminAdmission, err error) {
	defer func() {
		if recover() != nil {
			out, err = PlatformAdminAdmission{}, ErrUnavailable
		}
	}()
	if !s.Configured() || caller.Session.state == nil || intent == ([32]byte{}) || maxAge <= 0 || maxAge > PlatformAdminMaximumAge {
		return out, ErrUnauthenticated
	}
	source, err := caller.Session.Bindings()
	if err != nil {
		return out, ErrUnauthenticated
	}
	binding := identity.CommandBinding{TenantID: controlPlane, ActorID: identity.ActorID(source.UserID)}
	if err := validatePlatformAdminCaller(s, caller, binding, s.config.Clock.Now(), maxAge); err != nil {
		return out, err
	}
	csrf := CSRFBinding{TenantID: source.TenantID, SessionID: source.SessionID, SessionVersion: source.Version}
	if caller.Session.CSRFState().Check(csrf, token, key) != nil {
		return out, ErrCSRFDenied
	}
	return PlatformAdminAdmission{state: &platformAdminAdmissionState{caller: caller, tenant: controlPlane, actor: source.UserID, csrf: token, intent: intent, bound: maxAge}}, nil
}

// validatePlatformAdminCaller applies the administrator-write profile and
// then the deployment's tighter TOTP age bound.
func validatePlatformAdminCaller(s *SessionService, caller GetResult, binding identity.CommandBinding, now time.Time, bound time.Duration) error {
	if err := validateAdminSessionCaller(s, caller, binding, now); err != nil {
		return err
	}
	factor, err := caller.Session.MFAAuthentication().Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	at, err := caller.Session.DeadlineInstant(now)
	if err != nil || at.Sub(factor.VerifiedAt) >= bound {
		return identity.ForbiddenError{}
	}
	return nil
}

// Validate checks this service's original, still-fresh platform
// administrator admission at trusted current time, under the bound it was
// prepared with. It neither reads the primary nor renews the original cutoff.
func (a PlatformAdminAdmission) Validate(service *SessionService, now time.Time) error {
	if a.state == nil {
		return ErrUnauthenticated
	}
	return validatePlatformAdminCaller(service, a.state.caller, identity.CommandBinding{TenantID: a.state.tenant, ActorID: identity.ActorID(a.state.actor)}, now, a.state.bound)
}

// Actor returns the control-plane administrator the admission was prepared
// for.
func (a PlatformAdminAdmission) Actor() (identity.TenantID, identity.UserID, bool) {
	if a.state == nil {
		return "", "", false
	}
	return a.state.tenant, a.state.actor, true
}

// Caller returns the original administrator session, not fresh primary
// state. The native owner rechecks it and CSRFToken against the stored
// session inside its protected Work.
func (a PlatformAdminAdmission) Caller() Session {
	if a.state == nil {
		return Session{}
	}
	return a.state.caller.Session
}

// CSRFToken returns opaque input for the trusted native transactional owner.
// It is not proof; do not reveal, serialize or retain it after the attempt.
func (a PlatformAdminAdmission) CSRFToken() CSRFToken {
	if a.state == nil {
		return CSRFToken{}
	}
	return a.state.csrf
}

// Intent returns the request intent digest the admission is bound to.
func (a PlatformAdminAdmission) Intent() [32]byte {
	if a.state == nil {
		return [32]byte{}
	}
	return a.state.intent
}

// ValidUntil returns the original exclusive deadline, never current permission.
func (a PlatformAdminAdmission) ValidUntil() time.Time {
	if a.state == nil {
		return time.Time{}
	}
	return a.state.caller.ValidUntil()
}

// Format redacts administrator custody.
func (PlatformAdminAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("session.PlatformAdminAdmission(redacted)"))
}

// MarshalJSON denies implicit custody serialization.
func (PlatformAdminAdmission) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit custody serialization.
func (PlatformAdminAdmission) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
