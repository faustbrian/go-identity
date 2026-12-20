package session

import (
	"fmt"

	identity "github.com/faustbrian/go-identity"
)

// ProfileUpdateRequest supplies the original cookie credential and synchronizer
// plus keyed self-profile intent. TenantID comes from trusted routing. No actor,
// target, policy context or privileged lifecycle fields are accepted. Preserve
// CommandID and all intent across retries; empty name/image mean omitted.
type ProfileUpdateRequest struct {
	TenantID         identity.TenantID
	Credential       Credential
	CSRF             CSRFToken
	CommandID        identity.CommandID
	ExpectedVersion  uint64
	Name, Image      string
	AdditionalFields []identity.AttributeUpdate
}

func (ProfileUpdateRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("session.ProfileUpdateRequest(redacted)"))
}
func (ProfileUpdateRequest) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (ProfileUpdateRequest) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
