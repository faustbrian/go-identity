package session

import (
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// APIKeyExpiryAdministrator holds original ordinary password/TOTP cookie
// custody for one exact API-key expiry batch. Zero is invalid; copies do not
// renew the original admission. It is not tenant-wide cleanup permission,
// current factor authority, primary session state or durable execution proof.
type APIKeyExpiryAdministrator struct{ admission AdminSessionRevocation }

// PrepareAPIKeyExpiryAdministrator binds the original administrator cookie
// and stored synchronizer to one apikey-delete-expired-v1 batch. Actor and user
// must be the same human; the record must be the command's own batch identity.
// This performs no IO, authorization decision or durable effect. The native
// API-key owner must independently authorize tenant cleanup and recheck the
// original validity, current session/factor authority and exact stored CSRF in
// its protected Work, using its own selected CSRF-key policy.
func (s *SessionService) PrepareAPIKeyExpiryAdministrator(caller GetResult, binding identity.CommandBinding, token CSRFToken, key CSRFKey) (APIKeyExpiryAdministrator, error) {
	if binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) || binding.RecordID != string(binding.CommandID) {
		return APIKeyExpiryAdministrator{}, ErrInvalidSessionCommand
	}
	op := identity.FeatureOperation{Owner: "identity/apikey", OperationID: "identity.apikey.delete-expired", SchemaID: "apikey-delete-expired-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	admission, err := s.prepareAdminRevocation(caller, binding, op, token, key)
	if err != nil {
		return APIKeyExpiryAdministrator{}, err
	}
	return APIKeyExpiryAdministrator{admission: admission}, nil
}

// Validate checks this service's unchanged original admission and freshness at
// trusted current time. It does not read current state or renew the deadline.
func (a APIKeyExpiryAdministrator) Validate(service *SessionService, now time.Time) error {
	return a.admission.Validate(service, now)
}

// Binding returns the exact operation, human and batch correlation, not access.
func (a APIKeyExpiryAdministrator) Binding() (identity.CommandBinding, bool) {
	return a.admission.Binding()
}

// Caller returns the original administrator session, not fresh primary state.
func (a APIKeyExpiryAdministrator) Caller() Session { return a.admission.Caller() }

// CSRFToken returns opaque input for the trusted native transactional owner.
// It is not proof; do not reveal, serialize or retain it after the attempt.
func (a APIKeyExpiryAdministrator) CSRFToken() CSRFToken { return a.admission.CSRFToken() }

// ValidUntil returns the original exclusive deadline, never current permission.
func (a APIKeyExpiryAdministrator) ValidUntil() time.Time { return a.admission.ValidUntil() }

// Format redacts both administrator custody and exact command identifiers.
func (APIKeyExpiryAdministrator) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("session.APIKeyExpiryAdministrator(redacted)"))
}

// MarshalJSON denies implicit custody serialization.
func (APIKeyExpiryAdministrator) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit custody serialization.
func (APIKeyExpiryAdministrator) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
