package session

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
)

// TrustedDeviceLookupKey holds independent HMAC material for trusted-device
// lookup. Rotate with a new positive version; retain the old versions only for
// still-supported credentials. Zero is invalid. No key material is returned.
type TrustedDeviceLookupKey struct{ key DigestKey }

// NewTrustedDeviceLookupKey copies 32–64 bytes of independent secret material.
// The deployment owns key generation, rotation, and source-buffer erasure.
func NewTrustedDeviceLookupKey(version uint32, material []byte) (TrustedDeviceLookupKey, error) {
	key, err := NewDigestKey(version, material)
	if err != nil {
		return TrustedDeviceLookupKey{}, err
	}
	var nonzero byte
	for _, b := range material {
		nonzero |= b
	}
	if nonzero == 0 {
		return TrustedDeviceLookupKey{}, ErrInvalidDigest
	}
	return TrustedDeviceLookupKey{key: key}, nil
}

// TrustedDeviceLookupScope comes from the configured deployment and the
// original primary authentication. This scope cannot prove either authority.
type TrustedDeviceLookupScope struct {
	Deployment string
	TenantID   identity.TenantID
	UserID     identity.UserID
}

// TrustedDeviceLookupDigest is a persistence projection only. Store both
// fields with the original scope. It is not a session or fresh-factor proof.
type TrustedDeviceLookupDigest struct {
	state *trustedDeviceLookupDigestState
}

type trustedDeviceLookupDigestState struct {
	version uint32
	sum     [32]byte
}

// Bindings explicitly copies lookup material for trusted persistence. An
// invalid digest returns zeros. Neither value should appear in diagnostics.
func (d TrustedDeviceLookupDigest) Bindings() (keyVersion uint32, sum [32]byte) {
	if d.state == nil {
		return 0, [32]byte{}
	}
	return d.state.version, d.state.sum
}

// DigestForTrustedDevice computes a separate HMAC-SHA-256 lookup for an exact
// 32-byte token. It frames the key version and the length-prefixed deployment,
// tenant and user before the token. All scoped values must be prevalidated
// canonical identifiers. This method neither consumes nor reveals the token.
// The native owner must separately authenticate the retained original device,
// factor, issuing-session and policy versions and check eligibility at use.
func (t Token) DigestForTrustedDevice(key TrustedDeviceLookupKey, scope TrustedDeviceLookupScope) (TrustedDeviceLookupDigest, error) {
	var raw [32]byte
	if t.state == nil || len(t.state.wire) != base64.RawURLEncoding.EncodedLen(len(raw)) {
		return TrustedDeviceLookupDigest{}, ErrInvalidToken
	}
	if key.key.state == nil || !authorityKey(scope.Deployment, 128) ||
		!authorityKey(string(scope.TenantID), 128) || !authorityKey(string(scope.UserID), 128) {
		return TrustedDeviceLookupDigest{}, ErrInvalidDigest
	}
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], []byte(t.state.wire))
	if err != nil || n != len(raw) {
		return TrustedDeviceLookupDigest{}, ErrInvalidToken
	}
	defer clear(raw[:])
	k := key.key.state
	h := hmac.New(sha256.New, k.material[:k.size])
	h.Write([]byte("golib-mfa-trusted-device-lookup-v1\x00"))
	var field [4]byte
	binary.BigEndian.PutUint32(field[:], k.version)
	h.Write(field[:])
	for _, value := range []string{scope.Deployment, string(scope.TenantID), string(scope.UserID)} {
		binary.BigEndian.PutUint16(field[:2], uint16(len(value)))
		h.Write(field[:2])
		h.Write([]byte(value))
	}
	h.Write(raw[:])
	digest := &trustedDeviceLookupDigestState{version: k.version}
	h.Sum(digest.sum[:0])
	return TrustedDeviceLookupDigest{state: digest}, nil
}

// Format hides both secret key and stable lookup material in diagnostics.
func (TrustedDeviceLookupKey) Format(s fmt.State, _ rune)    { io.WriteString(s, "[REDACTED]") }
func (TrustedDeviceLookupDigest) Format(s fmt.State, _ rune) { io.WriteString(s, "[REDACTED]") }

// LogValue emits only a redaction marker.
func (TrustedDeviceLookupKey) LogValue() slog.Value    { return slog.StringValue("[REDACTED]") }
func (TrustedDeviceLookupDigest) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// MarshalJSON and MarshalText deny implicit serialization of lookup custody.
func (TrustedDeviceLookupKey) MarshalJSON() ([]byte, error)    { return nil, ErrSecretSerialization }
func (TrustedDeviceLookupKey) MarshalText() ([]byte, error)    { return nil, ErrSecretSerialization }
func (TrustedDeviceLookupDigest) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (TrustedDeviceLookupDigest) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
