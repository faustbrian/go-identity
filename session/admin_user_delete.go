package session

import (
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// AdminUserDeleteAdmission holds original ordinary password/TOTP cookie
// custody bound to one identity.admin.user-delete request intent, whose
// stored synchronizer was checked. Zero is invalid; copies do not renew the
// original admission, and an admission for another administrator write
// cannot stand in for it. It is not deletion permission: the native owner
// still authorizes the actor, fences the actor's authority and the target's
// versions and, inside its Work, rechecks the stored session and
// synchronizer and compares the intent with the request it executes.
type AdminUserDeleteAdmission struct {
	state *adminUserDeleteAdmissionState
}

// adminUserDeleteAdmissionState is this admission's own state type, so the admission cannot be
// converted to another operation's.
type adminUserDeleteAdmissionState struct{ adminWriteAdmissionState }

const adminUserDeleteOperation = "identity.admin.user-delete"

// shared returns the state only when it was prepared for this operation.
func (a AdminUserDeleteAdmission) shared() *adminWriteAdmissionState {
	if a.state == nil {
		return nil
	}
	return a.state.of(adminUserDeleteOperation)
}

// PrepareAdminUserDelete checks that caller is this service's original
// administrator cookie session on tenant under the administrator-write
// profile (a fresh password session with a TOTP confirmation under fifteen
// minutes old) and that token matches its stored CSRF synchronizer. intent is
// the transport's non-zero digest of the exact request (target, reason,
// expected versions, retention policy and request key); the admission is
// bound to it. The actor is the caller's own user. This performs no IO,
// authorization decision or durable effect.
func (s *SessionService) PrepareAdminUserDelete(caller GetResult, tenant identity.TenantID, intent [32]byte, token CSRFToken, key CSRFKey) (out AdminUserDeleteAdmission, err error) {
	defer func() {
		if recover() != nil {
			out, err = AdminUserDeleteAdmission{}, ErrUnavailable
		}
	}()
	state, err := s.prepareAdminWrite(adminUserDeleteOperation, caller, tenant, intent, token, key)
	if err != nil {
		return out, err
	}
	return AdminUserDeleteAdmission{state: &adminUserDeleteAdmissionState{state}}, nil
}

// Validate checks this service's original, still-fresh administrator
// admission at trusted current time. It neither reads the primary nor renews
// the original cutoff.
func (a AdminUserDeleteAdmission) Validate(service *SessionService, now time.Time) error {
	return a.shared().validate(service, now)
}

// Actor returns the administrator user the admission was prepared for.
func (a AdminUserDeleteAdmission) Actor() (identity.TenantID, identity.UserID, bool) {
	return a.shared().actorOf()
}

// Caller returns the original administrator session, not fresh primary
// state. The native owner rechecks it and CSRFToken against the stored
// session inside its protected Work.
func (a AdminUserDeleteAdmission) Caller() Session { return a.shared().session() }

// CSRFToken returns opaque input for the trusted native transactional owner.
// It is not proof; do not reveal, serialize or retain it after the attempt.
func (a AdminUserDeleteAdmission) CSRFToken() CSRFToken { return a.shared().token() }

// Intent returns the request intent digest the admission is bound to; the
// native owner compares it with the request it executes.
func (a AdminUserDeleteAdmission) Intent() [32]byte { return a.shared().boundIntent() }

// ValidUntil returns the original exclusive deadline, never current permission.
func (a AdminUserDeleteAdmission) ValidUntil() time.Time { return a.shared().validUntil() }

// Format redacts administrator custody.
func (AdminUserDeleteAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("session.AdminUserDeleteAdmission(redacted)"))
}

// MarshalJSON denies implicit custody serialization.
func (AdminUserDeleteAdmission) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit custody serialization.
func (AdminUserDeleteAdmission) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
