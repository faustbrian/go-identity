package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func validateCanonicalSessionSelfRevokeSelection(c StoreConfiguration) error {
	if c.HTTPSession == nil || !c.HTTPSession.CanonicalSelfRevokeLifecycle {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_session_canonical_lifecycle"}
	if !c.HTTPSession.SelfRevoke || c.Session == nil || !c.Session.CanonicalLifecycleHistory {
		return invalid
	}
	// The public canonical envelope deliberately cannot encode legacy directory
	// IDs. Do not select an unusable route or normalize a configured tenant.
	for _, tenant := range c.Velocity.Tenants {
		if _, err := identity.ParseSubjectID(tenant); err != nil {
			return invalid
		}
	}
	return nil
}

// RevokeCanonicalWithAdmission shares the unchanged original authority checks;
// only its trusted profile and admission result select command construction.
// The returned original event is retained once in the selected native request,
// never inferred from callback invocation or converted from legacy admission.
func (s *sessionSelfRevokeState) RevokeCanonicalWithAdmission(ctx context.Context, in sessionhttp.SelfRevokeInput, admit sessionhttp.CanonicalSelfRevokeAdmission) (sessionhttp.SelfRevokeResult, error) {
	if s == nil || !s.canonicalLifecycle || admit == nil {
		return sessionhttp.SelfRevokeResult{}, session.ErrInvalidInput
	}
	return s.revokeAdmitted(ctx, in, admit)
}

func (s *sessionSelfRevokeState) validateSelfRevokeEvent(event identity.LifecycleEventID, command identity.CommandID) error {
	if !s.canonicalLifecycle {
		if event != "" {
			return session.ErrInvalidSessionCommand
		}
		return nil
	}
	if _, err := identity.ParseLifecycleEventID(string(event)); err != nil || string(event) == string(command) {
		return session.ErrInvalidSessionCommand
	}
	return nil
}

func (s *sessionSelfRevokeState) prepareSelfRevokeRequest(caller session.GetResult, target session.Session, binding identity.CommandBinding, proof session.CSRFToken, key session.CSRFKey, event identity.LifecycleEventID) (session.RevokeOneRequest, error) {
	if s == nil || s.reader == nil {
		return session.RevokeOneRequest{}, session.ErrInvalidInput
	}
	if err := s.validateSelfRevokeEvent(event, binding.CommandID); err != nil {
		return session.RevokeOneRequest{}, err
	}
	if s.canonicalLifecycle {
		command, err := session.NewCanonicalRevokeOneCommand(binding, target, event)
		if err != nil {
			return session.RevokeOneRequest{}, err
		}
		return s.reader.PrepareCanonicalRevokeOneWithCSRF(caller, command, proof, key)
	}
	command, err := session.NewRevokeOneCommand(binding, target)
	if err != nil {
		return session.RevokeOneRequest{}, session.ErrUnavailable
	}
	return s.reader.PrepareRevokeOneWithCSRF(caller, command, proof, key)
}
