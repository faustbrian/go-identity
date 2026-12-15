package reference

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"

	identity "github.com/faustbrian/go-identity"
)

// SecretProfile is an immutable closed configuration-secret encoding profile.
// Its zero value is invalid. It selects no stored credential, key purpose,
// persistence, authorization or application configuration.
type SecretProfile struct{ name string }

// NewSecretProfile accepts only "base64url-256" and "hex-256". Both encode
// exactly 32 cryptographically random bytes: unpadded canonical base64url uses
// 43 bytes and lowercase hexadecimal uses 64 bytes. Names are not normalized.
func NewSecretProfile(name string) (SecretProfile, error) {
	profile := SecretProfile{name: name}
	if profile.encodedLength() == 0 {
		return SecretProfile{}, identity.InvalidInputError{Field: "reference_secret_profile"}
	}
	return profile, nil
}

func (profile SecretProfile) encodedLength() int {
	switch profile.name {
	case "base64url-256":
		return base64.RawURLEncoding.EncodedLen(32)
	case "hex-256":
		return hex.EncodedLen(32)
	default:
		return 0
	}
}

// SecretMetadata contains only immutable safe profile metadata. It has no
// secret, digest, identifier or persistence reference. Its zero value is invalid.
type SecretMetadata struct {
	profile     string
	length      int
	entropyBits int
}

// Profile returns the closed profile name, or empty for zero metadata.
func (metadata SecretMetadata) Profile() string { return metadata.profile }

// Length returns encoded secret bytes, not entropy bytes; zero means invalid.
func (metadata SecretMetadata) Length() int { return metadata.length }

// EntropyBits returns the source entropy size; zero means invalid metadata.
func (metadata SecretMetadata) EntropyBits() int { return metadata.entropyBits }

// RevealOnceSecret owns one bounded secret. Value copies share one atomic
// reveal-or-destroy claim. Zero is invalid. The callback is the only disclosure
// path; neither diagnostics nor serialization expose the bytes. Destroy unused
// custody. Go cannot guarantee erasure of compiler/runtime or caller copies.
type RevealOnceSecret struct{ owner func() *generatedSecretOwner }

// pending owns the unclaimed buffer. Swap transfers exclusive ownership either
// to one synchronous borrower or to Destroy, without locking across callbacks.
type generatedSecretOwner struct {
	pending atomic.Pointer[generatedSecretBuffer]
}
type generatedSecretBuffer struct{ value []byte }

// Reveal admits one synchronous borrow across all copies. The callback receives
// an exact-capacity buffer and must obey ctx, retain neither it nor copies, and
// perform no asynchronous access. Every admitted exit clears the buffer, even
// on failure, cancellation or panic; the claim is never rearmed. Callback errors
// and panic values are discarded behind a redacted UnavailableError.
//
// Nil/cancelled contexts, nil callbacks and zero custody fail before admission.
// Concurrent, reentrant, destroyed or previously revealed custody conflicts.
// No goroutine is started: cancellation cannot interrupt a noncooperating
// callback, and its exclusive buffer is cleared only when it returns.
func (secret RevealOnceSecret) Reveal(ctx context.Context, use func(context.Context, []byte) error) (err error) {
	if ctx == nil || use == nil || secret.owner == nil {
		return identity.InvalidInputError{Field: "reference_secret_reveal"}
	}
	if err := generatedSecretContextError(ctx); err != nil {
		return err
	}
	buffer := secret.owner().pending.Swap(nil)
	if buffer == nil {
		return identity.ConflictError{}
	}
	completed := false
	defer func() {
		clear(buffer.value)
		if !completed {
			_ = recover()
			err = generatedSecretFailure(ctx)
		}
	}()
	if err := generatedSecretContextError(ctx); err != nil {
		completed = true
		return err
	}
	cause := use(ctx, buffer.value)
	completed = true
	if err := generatedSecretContextError(ctx); err != nil {
		return err
	}
	if cause != nil {
		return identity.UnavailableError{}
	}
	return nil
}

// Destroy terminally clears unclaimed material across every copy. It is
// concurrent-safe and idempotent, including on zero custody. An admitted
// callback retains exclusive ownership until its buffer is cleared on exit;
// Destroy neither waits for the callback nor races with its borrowed bytes.
func (secret RevealOnceSecret) Destroy() {
	if secret.owner == nil {
		return
	}
	if buffer := secret.owner().pending.Swap(nil); buffer != nil {
		clear(buffer.value)
	}
}

// ReferenceSecretGenerateRequest selects one closed configuration-secret profile.
type ReferenceSecretGenerateRequest struct{ Profile SecretProfile }

// ReferenceSecretGenerateResult returns ephemeral reveal-once custody and safe
// immutable metadata, never a reusable raw string or a stored credential.
type ReferenceSecretGenerateResult struct {
	Secret   RevealOnceSecret
	Metadata SecretMetadata
}

// ReferenceSecretGenerate is the offline DIRECT operator. It generates only
// fresh random material, without reading credentials or configuration, making
// network/database calls, persisting state or starting workers. Concurrent calls
// are independent. Nil context or zero/unknown profile is invalid; cancellation
// and deadlines return no partial result. Entropy failure retains crypto/rand's
// standard fail-stop behavior; no caller-supplied randomness is accepted.
func ReferenceSecretGenerate(ctx context.Context, req ReferenceSecretGenerateRequest) (ReferenceSecretGenerateResult, error) {
	if ctx == nil {
		return ReferenceSecretGenerateResult{}, identity.InvalidInputError{Field: "reference_secret_generate"}
	}
	if err := generatedSecretContextError(ctx); err != nil {
		return ReferenceSecretGenerateResult{}, err
	}
	length := req.Profile.encodedLength()
	// The retained secret-generate request/result contract caps encoded output
	// at 8192 bytes. Closed profiles are checked before any secret allocation.
	if length == 0 || length > 8192 {
		return ReferenceSecretGenerateResult{}, identity.InvalidInputError{Field: "reference_secret_profile"}
	}
	var raw [32]byte
	defer clear(raw[:])
	if _, err := rand.Read(raw[:]); err != nil {
		return ReferenceSecretGenerateResult{}, generatedSecretFailure(ctx)
	}
	encoded := make([]byte, length)
	switch req.Profile.name {
	case "base64url-256":
		base64.RawURLEncoding.Encode(encoded, raw[:])
	case "hex-256":
		hex.Encode(encoded, raw[:])
	}
	if err := generatedSecretContextError(ctx); err != nil {
		clear(encoded)
		return ReferenceSecretGenerateResult{}, err
	}
	owner := &generatedSecretOwner{}
	owner.pending.Store(&generatedSecretBuffer{value: encoded})
	return ReferenceSecretGenerateResult{
		Secret: RevealOnceSecret{owner: func() *generatedSecretOwner { return owner }},
		Metadata: SecretMetadata{
			profile: req.Profile.name, length: length, entropyBits: len(raw) * 8,
		},
	}, nil
}

func generatedSecretContextError(ctx context.Context) error {
	switch ctx.Err() {
	case nil:
		return nil
	case context.Canceled:
		return identity.CancelledError{}
	case context.DeadlineExceeded:
		return identity.DeadlineExceededError{}
	default:
		return identity.UnavailableError{}
	}
}

func generatedSecretFailure(ctx context.Context) error {
	if err := generatedSecretContextError(ctx); err != nil {
		return err
	}
	return identity.UnavailableError{}
}

func generatedSecretDisclosureError() error {
	return identity.InvalidInputError{Field: "reference_secret_disclosure"}
}

// Format redacts the complete profile for every formatting verb.
func (SecretProfile) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "reference.SecretProfile(redacted)")
}

// MarshalJSON refuses implicit profile export; use explicit metadata accessors.
func (SecretProfile) MarshalJSON() ([]byte, error) { return nil, generatedSecretDisclosureError() }

// MarshalText refuses implicit profile export.
func (SecretProfile) MarshalText() ([]byte, error) { return nil, generatedSecretDisclosureError() }

// LogValue redacts structured diagnostics.
func (SecretProfile) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// Format redacts the complete metadata object for every formatting verb.
func (SecretMetadata) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "reference.SecretMetadata(redacted)")
}

// MarshalJSON refuses implicit export; use only the explicit safe accessors.
func (SecretMetadata) MarshalJSON() ([]byte, error) { return nil, generatedSecretDisclosureError() }

// MarshalText refuses implicit metadata export.
func (SecretMetadata) MarshalText() ([]byte, error) { return nil, generatedSecretDisclosureError() }

// LogValue redacts structured diagnostics.
func (SecretMetadata) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// Format redacts secret custody for every formatting verb.
func (RevealOnceSecret) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "reference.RevealOnceSecret(redacted)")
}

// MarshalJSON refuses accidental transport or persistence of secret custody.
func (RevealOnceSecret) MarshalJSON() ([]byte, error) { return nil, generatedSecretDisclosureError() }

// MarshalText refuses accidental text or map-key disclosure.
func (RevealOnceSecret) MarshalText() ([]byte, error) { return nil, generatedSecretDisclosureError() }

// LogValue redacts structured diagnostics.
func (RevealOnceSecret) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// Format redacts the complete request for every formatting verb.
func (ReferenceSecretGenerateRequest) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "reference.ReferenceSecretGenerateRequest(redacted)")
}

// MarshalJSON refuses implicit request transport or persistence.
func (ReferenceSecretGenerateRequest) MarshalJSON() ([]byte, error) {
	return nil, generatedSecretDisclosureError()
}

// MarshalText refuses implicit request export.
func (ReferenceSecretGenerateRequest) MarshalText() ([]byte, error) {
	return nil, generatedSecretDisclosureError()
}

// LogValue redacts structured diagnostics.
func (ReferenceSecretGenerateRequest) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// Format redacts the complete result for every formatting verb.
func (ReferenceSecretGenerateResult) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "reference.ReferenceSecretGenerateResult(redacted)")
}

// MarshalJSON refuses accidental transport or persistence of the complete result.
func (ReferenceSecretGenerateResult) MarshalJSON() ([]byte, error) {
	return nil, generatedSecretDisclosureError()
}

// MarshalText refuses accidental result export.
func (ReferenceSecretGenerateResult) MarshalText() ([]byte, error) {
	return nil, generatedSecretDisclosureError()
}

// LogValue redacts structured diagnostics.
func (ReferenceSecretGenerateResult) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }
