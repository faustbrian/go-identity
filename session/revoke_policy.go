package session

// RevokePolicy is an immutable explicit session-disposition selection, not
// permission or evidence that revocation happened. Zero is invalid. The current
// administrative-password profile selects complete revocation only; no absent,
// preserve, factor-reset or trusted-device choice is inferred.
type RevokePolicy struct{ all bool }

// NewRevokeAllPolicy selects complete session revocation without IO or authority.
// Copies are safe for concurrent reads and cannot change the selected profile.
func NewRevokeAllPolicy() RevokePolicy { return RevokePolicy{all: true} }

// Profile returns the exact selected disposition for trusted command mapping.
// Zero returns ErrInvalidInput; neither result grants execution permission.
func (p RevokePolicy) Profile() (string, error) {
	if !p.all {
		return "", ErrInvalidInput
	}
	return "revoke-all", nil
}

// MarshalJSON denies an ambiguous empty-object encoding of opaque selection.
func (RevokePolicy) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit selection loss; trusted transports use Profile.
func (RevokePolicy) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
