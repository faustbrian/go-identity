package session

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// adminWriteAdmissionState is the shared custody of an administrator write
// admission: the operation it was prepared for, the original caller, its
// tenant and user, the checked synchronizer and the request intent the
// admission is bound to. Each operation keeps it behind its own state type
// in its own admission type, so neither a call site nor a conversion can
// present one operation's admission for another; the operation recorded at
// preparation is checked again on every use.
type adminWriteAdmissionState struct {
	operation string
	caller    GetResult
	tenant    identity.TenantID
	actor     identity.UserID
	csrf      CSRFToken
	intent    [32]byte
}

// prepareAdminWrite checks that caller is this service's original
// administrator cookie session on tenant under the administrator-write
// profile and that token matches its stored CSRF synchronizer, and binds the
// non-zero intent. It performs no IO.
func (s *SessionService) prepareAdminWrite(operation string, caller GetResult, tenant identity.TenantID, intent [32]byte, token CSRFToken, key CSRFKey) (adminWriteAdmissionState, error) {
	if !s.Configured() || caller.Session.state == nil || intent == ([32]byte{}) || operation == "" {
		return adminWriteAdmissionState{}, ErrUnauthenticated
	}
	source, err := caller.Session.Bindings()
	if err != nil {
		return adminWriteAdmissionState{}, ErrUnauthenticated
	}
	binding := identity.CommandBinding{TenantID: tenant, ActorID: identity.ActorID(source.UserID)}
	if err := validateAdminSessionCaller(s, caller, binding, s.config.Clock.Now()); err != nil {
		return adminWriteAdmissionState{}, err
	}
	csrf := CSRFBinding{TenantID: source.TenantID, SessionID: source.SessionID, SessionVersion: source.Version}
	if caller.Session.CSRFState().Check(csrf, token, key) != nil {
		return adminWriteAdmissionState{}, ErrCSRFDenied
	}
	return adminWriteAdmissionState{operation: operation, caller: caller, tenant: tenant, actor: source.UserID, csrf: token, intent: intent}, nil
}

// of returns the shared state when it was prepared for operation, or nil.
func (a *adminWriteAdmissionState) of(operation string) *adminWriteAdmissionState {
	if a == nil || a.operation != operation {
		return nil
	}
	return a
}

func (a *adminWriteAdmissionState) validate(service *SessionService, now time.Time) error {
	if a == nil {
		return ErrUnauthenticated
	}
	return validateAdminSessionCaller(service, a.caller, identity.CommandBinding{TenantID: a.tenant, ActorID: identity.ActorID(a.actor)}, now)
}

func (a *adminWriteAdmissionState) actorOf() (identity.TenantID, identity.UserID, bool) {
	if a == nil {
		return "", "", false
	}
	return a.tenant, a.actor, true
}

func (a *adminWriteAdmissionState) session() Session {
	if a == nil {
		return Session{}
	}
	return a.caller.Session
}

func (a *adminWriteAdmissionState) token() CSRFToken {
	if a == nil {
		return CSRFToken{}
	}
	return a.csrf
}

func (a *adminWriteAdmissionState) boundIntent() [32]byte {
	if a == nil {
		return [32]byte{}
	}
	return a.intent
}

func (a *adminWriteAdmissionState) validUntil() time.Time {
	if a == nil {
		return time.Time{}
	}
	return a.caller.ValidUntil()
}
