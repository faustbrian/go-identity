package session

import (
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
)

// RevokeOneRequest retains an exact target command and the original opaque
// authenticated caller admission. Zero is invalid. Copies preserve the original
// exclusive deadline; no constructor accepts caller-built principal fields.
// This is authentication custody, not policy permission, durable execution or
// evidence that the target is still active. The owned executor must recheck
// original caller and target owners, policy and deadline in its sole transaction.
type RevokeOneRequest struct{ state *revokeOneRequestState }

type revokeOneRequestState struct {
	command SessionCommand
	caller  GetResult
	csrf    CSRFToken
}

// PrepareRevokeOne freezes a target command with a positive Get result from
// this exact configured service. It performs no IO, reservation or mutation and
// never renews admission. The target must share the caller's tenant, effective
// user and audience; the command actor must be that user. A same-ID target must
// retain the entire original caller record, not just its version. Independent
// sibling targets remain distinct from the authenticating source session.
// Ordinary logout does not require fresh login. Policy authorization, current
// owner locks and idempotent absent/revoked handling remain executor obligations.
// Clock failures are redacted. Dependencies must remain alive through execution.
func (s *SessionService) PrepareRevokeOne(caller GetResult, command SessionCommand) (out RevokeOneRequest, err error) {
	target, targeted := command.RevokeOne()
	return s.prepareRevokeOneTarget(caller, command, target, targeted)
}

// PrepareCanonicalRevokeOne explicitly retains an already-selected canonical
// command, including its original event identity, with this service's original
// opaque caller admission. It performs the same caller/source/target/deadline
// checks as PrepareRevokeOne and adds no fresh-login or execution authority.
// Legacy commands cannot select this profile, and legacy preparation continues
// to reject canonical commands. No command conversion or event allocation runs.
func (s *SessionService) PrepareCanonicalRevokeOne(caller GetResult, command SessionCommand) (RevokeOneRequest, error) {
	selected, targeted := command.CanonicalRevokeOne()
	// This scalar target projection is used only by the shared admission guard.
	// The unchanged selected command (not a legacy replacement) is retained.
	target := RevokeOneCommandSpec{Binding: selected.Binding, Session: selected.Session}
	return s.prepareRevokeOneTarget(caller, command, target, targeted)
}

func (s *SessionService) prepareRevokeOneTarget(caller GetResult, command SessionCommand, target RevokeOneCommandSpec, targeted bool) (out RevokeOneRequest, err error) {
	defer func() {
		if recover() != nil {
			out, err = RevokeOneRequest{}, ErrUnavailable
		}
	}()
	if s == nil || s.reader == nil {
		return out, ErrInvalidInput
	}
	if caller.validity == nil || caller.validity.owner != s || caller.ValidateAt(s.config.Clock.Now()) != nil {
		return out, ErrUnauthenticated
	}
	if !targeted {
		return out, ErrInvalidSessionCommand
	}
	source, _ := caller.Session.Bindings()
	destination, _ := target.Session.Bindings()
	if destination.TenantID != source.TenantID || destination.UserID != source.UserID || destination.Audience != source.Audience || target.Binding.ActorKind != authorization.SubjectUser || string(target.Binding.ActorID) != string(source.UserID) || (destination.SessionID == source.SessionID && !sameIssuedSession(target.Session, caller.Session)) {
		return out, ErrUnauthenticated
	}
	return RevokeOneRequest{state: &revokeOneRequestState{command: command, caller: caller}}, nil
}

// PrepareRevokeOneWithCSRF additionally retains synchronizer-token custody for
// the original cookie-authenticated caller. The key must be the exact eligible
// state-named key from trusted deployment policy. This structural check performs
// no IO and does not replace primary admission. The owned executor must select
// its own trusted key, recheck the token against this frozen original on its
// original protected transaction after acquiring mutation fences, and abort on
// error. No raw token/key may enter command intents, audit or recovery records.
// Existing PrepareRevokeOne remains the trusted direct/bearer profile.
func (s *SessionService) PrepareRevokeOneWithCSRF(caller GetResult, command SessionCommand, token CSRFToken, key CSRFKey) (RevokeOneRequest, error) {
	request, err := s.PrepareRevokeOne(caller, command)
	if err != nil {
		return RevokeOneRequest{}, err
	}
	return retainRevokeOneCSRF(caller, request, token, key)
}

// PrepareCanonicalRevokeOneWithCSRF explicitly retains the selected canonical
// command and original cookie synchronizer custody. The transport, named trusted
// key and token checks are identical to PrepareRevokeOneWithCSRF; the original
// source/deadline are never replaced. Native execution must independently select
// and recheck this exact profile on its existing protected transaction.
func (s *SessionService) PrepareCanonicalRevokeOneWithCSRF(caller GetResult, command SessionCommand, token CSRFToken, key CSRFKey) (RevokeOneRequest, error) {
	request, err := s.PrepareCanonicalRevokeOne(caller, command)
	if err != nil {
		return RevokeOneRequest{}, err
	}
	return retainRevokeOneCSRF(caller, request, token, key)
}

func retainRevokeOneCSRF(caller GetResult, request RevokeOneRequest, token CSRFToken, key CSRFKey) (RevokeOneRequest, error) {
	spec, _ := caller.Session.Bindings()
	if caller.validity.transport != CredentialCookie || caller.Session.CSRFState().Check(CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, token, key) != nil {
		return RevokeOneRequest{}, ErrCSRFDenied
	}
	request.state.csrf = token
	return request, nil
}

// CSRFToken returns optional opaque input custody for trusted native admission,
// not a validity proof or serialization projection. Zero and legacy direct
// requests return zero,false. Copies share original reveal custody; admission
// must never Reveal it. Key selection remains the executor's trusted policy.
func (r RevokeOneRequest) CSRFToken() (CSRFToken, bool) {
	if r.state == nil || r.state.csrf.token.state == nil {
		return CSRFToken{}, false
	}
	return r.state.csrf, true
}

// Validate checks private caller provenance against trusted configured service
// and time, not request-selected dependencies. The original exclusive deadline,
// backward-clock and lifetime checks apply. It does not refresh authority or
// require fresh authentication. The durable owner must call this before
// reservation and final commit, and atomically compare current source/target
// owner bindings and policy; a structural Command or Caller cannot replace it.
func (r RevokeOneRequest) Validate(service *SessionService, now time.Time) error {
	if r.state == nil || service == nil || r.state.caller.validity == nil || r.state.caller.validity.owner != service {
		return ErrUnauthenticated
	}
	return r.state.caller.ValidateAt(now)
}

// Command returns the immutable exact target projection; zero returns false.
// This loses private caller custody and cannot independently authorize execution.
func (r RevokeOneRequest) Command() (SessionCommand, bool) {
	if r.state == nil {
		return SessionCommand{}, false
	}
	return r.state.command, true
}

// Caller returns the original authenticating source record, not the target.
// Zero returns zero. This is historical metadata only; the executor must use
// original opaque request admission and recheck this source's active owners.
func (r RevokeOneRequest) Caller() Session {
	if r.state == nil {
		return Session{}
	}
	return r.state.caller.Session
}

// ValidUntil returns the preserved original exclusive admission deadline.
// Zero returns zero. The timestamp alone cannot establish caller provenance.
func (r RevokeOneRequest) ValidUntil() time.Time {
	if r.state == nil {
		return time.Time{}
	}
	return r.state.caller.ValidUntil()
}

// Format prevents scope, credential and caller linkage disclosure.
func (RevokeOneRequest) Format(s fmt.State, _ rune) {
	io.WriteString(s, "session.RevokeOneRequest(redacted)")
}

// MarshalJSON rejects implicit authentication request persistence/export.
func (RevokeOneRequest) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText rejects text and map-key disclosure of caller custody.
func (RevokeOneRequest) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
