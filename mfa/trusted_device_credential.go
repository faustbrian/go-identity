package mfa

import (
	"fmt"
	"io"
	"log/slog"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// TrustedDeviceCredential carries ephemeral delivery custody and the original
// absolute expiry. Copies share the underlying Token's single Reveal. This is
// not authentication or proof of a committed issuance. A zero value is absent.
type TrustedDeviceCredential struct{ state *trustedDeviceCredentialState }

type trustedDeviceCredentialState struct {
	token     session.Token
	expiresAt time.Time
}

// NewTrustedDeviceCredential wraps the native owner's original token after a
// first known commit. It does not create, renew, reveal, or authorize a token.
// Never construct a delivery result from receipt-only recovery or replay.
func NewTrustedDeviceCredential(token session.Token, expiresAt time.Time) (TrustedDeviceCredential, error) {
	if token == (session.Token{}) || !trustedDeviceTime(expiresAt) {
		return TrustedDeviceCredential{}, identity.InvalidInputError{Field: "trusted_device_credential"}
	}
	return TrustedDeviceCredential{state: &trustedDeviceCredentialState{token: token, expiresAt: expiresAt.UTC().Round(0)}}, nil
}

// Bindings borrows the opaque token and original expiry for explicit transport
// delivery. It does not reveal the token or give aliases another Reveal.
func (d TrustedDeviceCredential) Bindings() (session.Token, time.Time, error) {
	if d.state == nil {
		return session.Token{}, time.Time{}, identity.InvalidInputError{Field: "trusted_device_credential"}
	}
	return d.state.token, d.state.expiresAt, nil
}

// Format prevents diagnostics from disclosing the transport credential.
func (TrustedDeviceCredential) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfa.TrustedDeviceCredential(redacted)")
}

// LogValue exposes only a fixed diagnostic marker.
func (TrustedDeviceCredential) LogValue() slog.Value {
	return slog.StringValue("mfa.TrustedDeviceCredential(redacted)")
}

// MarshalJSON denies implicit transport credential export.
func (TrustedDeviceCredential) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text and map-key export.
func (TrustedDeviceCredential) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
