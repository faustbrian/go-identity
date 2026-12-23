package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
)

// PopupAcknowledgement is the one-use secret an opener window holds in memory
// for a popup-mode signin. The opener must draw its 32 bytes from a CSPRNG,
// in a browser crypto.getRandomValues, never Math.random or a value derived
// from the flow, user or time. It sends only its PopupCommitment to
// signin-start and reveals the secret once, to popup-complete, which accepts
// the popup result only when the secret hashes to the start's commitment. It
// is never sent to the popup window, the provider or the popup page.
//
// The value is a fixed-size array, so a copy is an independent secret: call
// Destroy on every copy the caller keeps once it is no longer needed.
type PopupAcknowledgement struct{ secret [32]byte }

// Destroy zeroes this copy of the secret; it is then no longer Valid.
func (a *PopupAcknowledgement) Destroy() {
	if a != nil {
		clear(a.secret[:])
	}
}

// ParsePopupAcknowledgement accepts exactly the canonical 43-character
// unpadded base64url encoding of 32 bytes.
func ParsePopupAcknowledgement(raw string) (PopupAcknowledgement, error) {
	if !canonical32(raw) {
		return PopupAcknowledgement{}, failure(InvalidInput, nil)
	}
	decoded, _ := base64.RawURLEncoding.Strict().DecodeString(raw)
	defer clear(decoded)
	var out PopupAcknowledgement
	copy(out.secret[:], decoded)
	if out.secret == ([32]byte{}) {
		return PopupAcknowledgement{}, failure(InvalidInput, nil)
	}
	return out, nil
}

// Commitment returns SHA-256 of the secret, the value signin-start binds.
func (a PopupAcknowledgement) Commitment() PopupCommitment {
	return PopupCommitment(sha256.Sum256(a.secret[:]))
}

// Valid reports whether the acknowledgement was parsed, not whether it matches
// any transaction.
func (a PopupAcknowledgement) Valid() bool { return a.secret != ([32]byte{}) }

// Format redacts the acknowledgement secret.
func (PopupAcknowledgement) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.PopupAcknowledgement(redacted)"))
}

// MarshalJSON rejects export of the acknowledgement secret.
func (PopupAcknowledgement) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText rejects text export of the acknowledgement secret.
func (PopupAcknowledgement) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// PopupCommitment is SHA-256 of a PopupAcknowledgement. A nonzero commitment on
// SigninStartRequest selects popup delivery; it is not itself a secret.
type PopupCommitment [32]byte

// ParsePopupCommitment accepts exactly the canonical 43-character unpadded
// base64url encoding of a nonzero 32-byte commitment.
func ParsePopupCommitment(raw string) (PopupCommitment, error) {
	if !canonical32(raw) {
		return PopupCommitment{}, failure(InvalidInput, nil)
	}
	decoded, _ := base64.RawURLEncoding.Strict().DecodeString(raw)
	out := PopupCommitment(decoded)
	if out == (PopupCommitment{}) {
		return PopupCommitment{}, failure(InvalidInput, nil)
	}
	return out, nil
}

// PopupChannel names one popup transaction's result channel. The native owner
// derives it from the tenant and transaction, so it is stable across start
// replays; it routes and binds the popup result but proves nothing alone.
type PopupChannel string

// Valid reports the canonical 43-character base64url shape.
func (c PopupChannel) Valid() bool { return canonical32(string(c)) }

// EncryptedIdentityResult is the sealed popup result handle: provider callback
// custody encrypted to the issuing deployment under associated data that binds
// the tenant and the popup channel. It carries no token, session or identity
// in the clear and is useless without the original flow cookie, device and
// PopupAcknowledgement.
type EncryptedIdentityResult string

// MaxEncryptedIdentityResultBytes bounds a sealed handle's text form.
const MaxEncryptedIdentityResultBytes = 8 << 10

// Valid reports a bounded unpadded base64url shape, not authenticity.
func (r EncryptedIdentityResult) Valid() bool {
	if len(r) < 1 || len(r) > MaxEncryptedIdentityResultBytes {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(string(r))
	return err == nil
}

// PopupCallbackRequest is a provider callback arriving in a popup window. Raw
// is the exact bounded query Callback was parsed from; the native owner seals
// it into the popup result instead of exchanging it.
type PopupCallbackRequest struct {
	Signin SigninCallbackRequest
	Raw    string
}

// Validate checks bounded shape only, without IO.
func (r PopupCallbackRequest) Validate() error {
	if len(r.Raw) < 1 || len(r.Raw) > 4<<10 {
		return failure(InvalidInput, nil)
	}
	return r.Signin.Validate()
}

// Format redacts the callback custody.
func (PopupCallbackRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.PopupCallbackRequest(redacted)"))
}

// MarshalJSON rejects export of callback custody.
func (PopupCallbackRequest) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText rejects text export of callback custody.
func (PopupCallbackRequest) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// PopupCallbackResult is what a popup page may hand to its opener. Exactly one
// of Result or Denied is set. Denied carries no provider text: the provider
// refusal already closed the transaction. TargetOrigin is the exact
// configured application origin, the only postMessage target allowed.
type PopupCallbackResult struct {
	Channel      PopupChannel
	Result       EncryptedIdentityResult
	Denied       bool
	TargetOrigin string
}

// PopupCompleteRequest presents a popup result to the opener's own origin.
// Channel and Result come from the popup page; Acknowledgement is the opener's
// in-memory secret. FlowCookie must be the original preauth cookie and
// Origin, Network and Device trusted transport attribution.
type PopupCompleteRequest struct {
	TenantID                identity.TenantID
	Provider                ProviderID
	Channel                 PopupChannel
	Result                  EncryptedIdentityResult
	Acknowledgement         PopupAcknowledgement
	FlowCookie              auth.BearerCredential
	Origin, Network, Device string
}

// Validate checks bounded shape only, without IO or decryption.
func (r PopupCompleteRequest) Validate() error {
	if !identifier(string(r.Provider)) || !r.Channel.Valid() || !r.Result.Valid() || !r.Acknowledgement.Valid() || !visible(r.Device, 1, 128) {
		return failure(InvalidInput, nil)
	}
	return validateRPBrowser(r.TenantID, r.FlowCookie, r.Origin, r.Network)
}

// Format redacts the acknowledgement, result and browser custody.
func (PopupCompleteRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.PopupCompleteRequest(redacted)"))
}

// MarshalJSON rejects export of the acknowledgement and browser custody.
func (PopupCompleteRequest) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText rejects text export of the acknowledgement and browser custody.
func (PopupCompleteRequest) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// PopupReplayedError is the definite identity.oauth.popup-complete.replayed
// outcome: the popup transaction was already completed, refused or denied, and
// no session or credential is returned.
type PopupReplayedError struct{}

func (PopupReplayedError) Error() string { return "oauth: popup transaction replayed" }

// PopupSignin supplies native popup-mode signin. PopupCallback seals a
// provider callback for the opener without reserving state or exchanging the
// code; PopupComplete checks the acknowledgement and then completes the
// original transaction through the same path as the redirect callback.
type PopupSignin interface {
	PopupCallback(context.Context, PopupCallbackRequest) (PopupCallbackResult, error)
	PopupComplete(context.Context, PopupCompleteRequest) (SigninCallbackResult, error)
}
