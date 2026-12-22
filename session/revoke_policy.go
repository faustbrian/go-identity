package session

type revokeDisposition uint8

const (
	revokePreserve revokeDisposition = iota + 1
	revokeOther
	revokeAll
)

// RevokePolicy is an immutable explicit session-disposition selection, not
// permission or evidence that revocation happened. Zero is invalid. Each owning
// workflow decides which selections it admits; administrative password set
// admits complete revocation only. No absent, factor-reset or trusted-device
// choice is inferred.
type RevokePolicy struct{ disposition revokeDisposition }

// NewPreserveSessionsPolicy selects continuation of eligible existing sessions
// without IO or authority. Owners may still deny it under a stricter minimum.
func NewPreserveSessionsPolicy() RevokePolicy { return RevokePolicy{revokePreserve} }

// NewRevokeOtherPolicy selects revocation of every selected session except the
// authenticated source session, without IO or authority.
func NewRevokeOtherPolicy() RevokePolicy { return RevokePolicy{revokeOther} }

// NewRevokeAllPolicy selects complete session revocation without IO or authority.
// Copies are safe for concurrent reads and cannot change the selected profile.
func NewRevokeAllPolicy() RevokePolicy { return RevokePolicy{revokeAll} }

// ParseRevokePolicy accepts exactly one canonical Profile name: "preserve",
// "revoke-other" or "revoke-all". Case, whitespace and aliases are rejected.
func ParseRevokePolicy(profile string) (RevokePolicy, error) {
	switch profile {
	case "preserve":
		return NewPreserveSessionsPolicy(), nil
	case "revoke-other":
		return NewRevokeOtherPolicy(), nil
	case "revoke-all":
		return NewRevokeAllPolicy(), nil
	}
	return RevokePolicy{}, ErrInvalidInput
}

// Profile returns the exact selected disposition for trusted command mapping.
// Zero returns ErrInvalidInput; neither result grants execution permission.
func (p RevokePolicy) Profile() (string, error) {
	switch p.disposition {
	case revokePreserve:
		return "preserve", nil
	case revokeOther:
		return "revoke-other", nil
	case revokeAll:
		return "revoke-all", nil
	}
	return "", ErrInvalidInput
}

// MarshalJSON denies an ambiguous empty-object encoding of opaque selection.
func (RevokePolicy) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit selection loss; trusted transports use Profile.
func (RevokePolicy) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
