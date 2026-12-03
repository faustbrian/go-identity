package session

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// SessionSetScope binds the container locator, tenant, service audience and
// exact effective HTTPS origin. Use server-resolved values. This scope by
// itself proves neither browser possession nor account membership.
type SessionSetScope struct {
	ContainerID string
	TenantID    identity.TenantID
	Audience    string
	Origin      string
}

func validSessionSetScope(s SessionSetScope) bool {
	return validSessionSetID(s.ContainerID) && authorityKey(string(s.TenantID), 128) && authorityKey(s.Audience, 256) &&
		strings.HasPrefix(s.Origin, "https://") && preAuthURL(s.Origin, true)
}

// SessionSetCredential holds the opaque browser-container credential. It is
// not a user session, and using it alone must never admit any member. Zero is
// invalid. Keep separate retained keys from session lookup and CSRF keys.
type SessionSetCredential struct{ token Token }

// NewSessionSetCredential allocates a fresh 32-byte browser secret. An
// explicitly selected, non-authorizing browser bootstrap may deliver it
// before enrollment so the original custody survives a lost enrollment
// response. Allocation never creates membership or authenticates a session.
func NewSessionSetCredential() (SessionSetCredential, error) {
	token, err := NewToken(32)
	if err != nil {
		return SessionSetCredential{}, err
	}
	return SessionSetCredential{token}, nil
}

// ParseSessionSetCredential accepts one canonical 32-byte wire secret from the
// selected host-only container cookie. Parsing creates no authority.
func ParseSessionSetCredential(wire string) (SessionSetCredential, error) {
	if len(wire) != base64.RawURLEncoding.EncodedLen(32) {
		return SessionSetCredential{}, ErrInvalidToken
	}
	token, err := ParseToken(wire)
	if err != nil {
		return SessionSetCredential{}, err
	}
	return SessionSetCredential{token}, nil
}

// Reveal returns this original secret once across copies. A trusted transport
// must deliver it only as original, server-issued custody, never on a retry
// or unknown enrollment outcome. It is not a session credential.
func (c SessionSetCredential) Reveal() (string, error) { return c.token.Reveal() }

// Digest uses the existing HMAC-SHA-256 lookup construction over a distinct
// account-set label, key version, length-framed scope and fixed token bytes.
// It neither exposes the secret nor proves a match to current primary state.
func (c SessionSetCredential) Digest(key DigestKey, scope SessionSetScope) (TokenDigest, error) {
	if c.token.state == nil {
		return TokenDigest{}, ErrInvalidToken
	}
	if key.state == nil || !validSessionSetScope(scope) {
		return TokenDigest{}, ErrInvalidDigest
	}
	var raw [32]byte
	if n, err := base64.RawURLEncoding.Decode(raw[:], []byte(c.token.state.wire)); err != nil || n != len(raw) {
		return TokenDigest{}, ErrInvalidToken
	}
	defer clear(raw[:])
	h := hmac.New(sha256.New, key.state.material[:key.state.size])
	_, _ = io.WriteString(h, "golib-session-account-set-v1\x00")
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], key.state.version)
	h.Write(length[:])
	for _, value := range []string{string(scope.TenantID), scope.ContainerID, scope.Audience, scope.Origin} {
		binary.BigEndian.PutUint16(length[:2], uint16(len(value)))
		h.Write(length[:2])
		_, _ = io.WriteString(h, value)
	}
	h.Write(raw[:])
	result := TokenDigest{KeyVersion: key.state.version}
	h.Sum(result.Sum[:0])
	return result, nil
}

// Format withholds the original browser secret.
func (SessionSetCredential) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "session.SessionSetCredential(redacted)")
}

// MarshalJSON denies inadvertent credential export.
func (SessionSetCredential) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies inadvertent text export of credential custody.
func (SessionSetCredential) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
