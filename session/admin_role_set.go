package session

import (
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// AdminRoleSetAdmission holds original ordinary password/TOTP cookie custody
// bound to one identity.admin.user-role-set request intent, whose stored
// synchronizer was checked. Zero is invalid; copies do not renew the original
// admission. It is not role-assignment permission: the native owner still
// authorizes the actor, enforces no-escalation, fences the actor's current
// authority and, inside its Work, rechecks the stored session and
// synchronizer and compares the intent with the request it executes.
type AdminRoleSetAdmission struct{ state *adminRoleSetAdmissionState }

// adminRoleSetAdmissionState is this admission's own state type, so the admission cannot be
// converted to another operation's.
type adminRoleSetAdmissionState struct{ adminWriteAdmissionState }

const adminRoleSetOperation = "identity.admin.user-role-set"

// shared returns the state only when it was prepared for this operation.
func (a AdminRoleSetAdmission) shared() *adminWriteAdmissionState {
	if a.state == nil {
		return nil
	}
	return a.state.of(adminRoleSetOperation)
}

// PrepareAdminRoleSet checks that caller is this service's original
// administrator cookie session on tenant under the administrator-write
// profile (a fresh password session with a TOTP confirmation under fifteen
// minutes old) and that token matches its stored CSRF synchronizer. intent
// is the transport's non-zero digest of the exact request (target, sets,
// expected version and request key); the admission is bound to it. The actor
// is the caller's own user. This performs no IO, authorization decision or
// durable effect.
func (s *SessionService) PrepareAdminRoleSet(caller GetResult, tenant identity.TenantID, intent [32]byte, token CSRFToken, key CSRFKey) (out AdminRoleSetAdmission, err error) {
	defer func() {
		if recover() != nil {
			out, err = AdminRoleSetAdmission{}, ErrUnavailable
		}
	}()
	state, err := s.prepareAdminWrite(adminRoleSetOperation, caller, tenant, intent, token, key)
	if err != nil {
		return out, err
	}
	return AdminRoleSetAdmission{state: &adminRoleSetAdmissionState{state}}, nil
}

// Validate checks this service's original, still-fresh administrator
// admission at trusted current time. It neither reads the primary nor renews
// the original cutoff.
func (a AdminRoleSetAdmission) Validate(service *SessionService, now time.Time) error {
	return a.shared().validate(service, now)
}

// Actor returns the administrator user the admission was prepared for.
func (a AdminRoleSetAdmission) Actor() (identity.TenantID, identity.UserID, bool) {
	return a.shared().actorOf()
}

// Caller returns the original administrator session, not fresh primary
// state. The native owner rechecks it and CSRFToken against the stored
// session inside its protected Work.
func (a AdminRoleSetAdmission) Caller() Session { return a.shared().session() }

// CSRFToken returns opaque input for the trusted native transactional owner.
// It is not proof; do not reveal, serialize or retain it after the attempt.
func (a AdminRoleSetAdmission) CSRFToken() CSRFToken { return a.shared().token() }

// Intent returns the request intent digest the admission is bound to; the
// native owner compares it with the request it executes.
func (a AdminRoleSetAdmission) Intent() [32]byte { return a.shared().boundIntent() }

// ValidUntil returns the original exclusive deadline, never current permission.
func (a AdminRoleSetAdmission) ValidUntil() time.Time { return a.shared().validUntil() }

// Format redacts administrator custody.
func (AdminRoleSetAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("session.AdminRoleSetAdmission(redacted)"))
}

// MarshalJSON denies implicit custody serialization.
func (AdminRoleSetAdmission) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit custody serialization.
func (AdminRoleSetAdmission) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
