// Package keys exercises the redactguard key-material rule.
package keys

import (
	"errors"
	"fmt"
	"log/slog"
)

var errRefused = errors.New("refused")

// KeyHolder keeps a key in an unexported field and redacts nothing.
type KeyHolder struct{ key [32]byte }

// keyState is an unexported holder of a secret.
type keyState struct{ secret []byte }

// KeyNested reaches the secret through a value struct.
type KeyNested struct{ Inner keyState }

// KeyRing keeps versioned keys in a map.
type KeyRing struct{ Keys map[uint32][32]byte }

// KeyLogged redacts Format and refuses encoders but logs through the
// default, which formats it, and has no LogValue.
type KeyLogged struct{ SigningKey [32]byte }

func (KeyLogged) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("keys.KeyLogged(redacted)")) }
func (KeyLogged) MarshalJSON() ([]byte, error) { return nil, errRefused }
func (KeyLogged) MarshalText() ([]byte, error) { return nil, errRefused }

// KeyComplete redacts every output.
type KeyComplete struct{ SigningKey [32]byte }

func (KeyComplete) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("keys.KeyComplete(redacted)")) }
func (KeyComplete) LogValue() slog.Value         { return slog.StringValue("keys.KeyComplete(redacted)") }
func (KeyComplete) MarshalJSON() ([]byte, error) { return nil, errRefused }
func (KeyComplete) MarshalText() ([]byte, error) { return nil, errRefused }

// KeyBehindComplete holds a key only inside a type that redacts itself.
type KeyBehindComplete struct{ Config KeyComplete }

// KeyPointer keeps its key behind a pointer, so fmt prints an address.
type KeyPointer struct{ key *[32]byte }

// PublicKeys holds only public material.
type PublicKeys struct{ PublicKey []byte }

// Digests holds bytes that are not named as keys.
type Digests struct{ Digest [32]byte }

// RawHolder keeps a redacting config under an unexported field, which fmt
// prints field by field.
type RawHolder struct{ config KeyComplete }

// KeyService keeps its key unexported, which JSON skips, so only its
// missing refusals are a gap.
type KeyService struct{ key [32]byte }

func (KeyService) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("keys.KeyService(redacted)")) }
func (KeyService) LogValue() slog.Value       { return slog.StringValue("keys.KeyService(redacted)") }

// KeyByPointer reaches a key only through a pointer, which JSON follows
// and fmt does not.
type KeyByPointer struct{ Ring *KeyRing }

// tokenState keeps a bearer token as a string.
type tokenState struct{ token string }

// CustomEncoder redacts fmt and logs but hand-writes JSON that includes
// its key, so its encoder is not a refusal.
type CustomEncoder struct{ SigningKey [32]byte }

func (CustomEncoder) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("keys.CustomEncoder(redacted)"))
}
func (CustomEncoder) LogValue() slog.Value { return slog.StringValue("keys.CustomEncoder(redacted)") }
func (c CustomEncoder) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("%q", c.SigningKey[:])), nil
}
func (CustomEncoder) MarshalText() ([]byte, error) { return nil, errRefused }

// Sealed keeps bytes whose name says nothing about what they are.
type Sealed struct{ Blob []byte }

// Mixed holds a benign named field beside raw bytes: an exemption for one
// clears only that one.
type Mixed struct {
	ScopeKey string
	Lookup   struct{ Sum [32]byte }
}

// UnexportedEncoder hand-writes JSON that includes an unexported key.
type UnexportedEncoder struct{ signingKey [32]byte }

func (UnexportedEncoder) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("keys.UnexportedEncoder(redacted)"))
}
func (UnexportedEncoder) LogValue() slog.Value {
	return slog.StringValue("keys.UnexportedEncoder(redacted)")
}
func (u UnexportedEncoder) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("%q", u.signingKey[:])), nil
}
func (UnexportedEncoder) MarshalText() ([]byte, error) { return nil, errRefused }

// PointerRefusal refuses JSON only through a pointer, so a value encodes
// its key.
type PointerRefusal struct{ SigningKey [32]byte }

func (PointerRefusal) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("keys.PointerRefusal(redacted)"))
}
func (PointerRefusal) LogValue() slog.Value          { return slog.StringValue("keys.PointerRefusal(redacted)") }
func (*PointerRefusal) MarshalJSON() ([]byte, error) { return nil, errRefused }
func (*PointerRefusal) MarshalText() ([]byte, error) { return nil, errRefused }

// embeddedKey is promoted into Promoter's JSON.
type embeddedKey struct{ SigningKey [32]byte }

// Promoter embeds an unexported struct, whose exported fields JSON writes.
type Promoter struct{ embeddedKey }

func (Promoter) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("keys.Promoter(redacted)")) }
func (Promoter) LogValue() slog.Value       { return slog.StringValue("keys.Promoter(redacted)") }

// GenericKeyed is a generic key holder that redacts every output.
type GenericKeyed[T any] struct {
	SigningKey [32]byte
	V          T
}

func (GenericKeyed[T]) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("keys.GenericKeyed(redacted)"))
}
func (GenericKeyed[T]) LogValue() slog.Value         { return slog.StringValue("keys.GenericKeyed(redacted)") }
func (GenericKeyed[T]) MarshalJSON() ([]byte, error) { return nil, errRefused }
func (GenericKeyed[T]) MarshalText() ([]byte, error) { return nil, errRefused }

// UsesGeneric reaches the key only through an instantiated GenericKeyed,
// whose refusals cover it.
type UsesGeneric struct{ G GenericKeyed[int] }

// GenericEncoder is a generic type whose own encoder writes its key.
type GenericEncoder[T any] struct{ signingKey [32]byte }

func (g GenericEncoder[T]) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("%q", g.signingKey[:])), nil
}

// UsesGenericEncoder reaches that key through an instantiation.
type UsesGenericEncoder struct{ G GenericEncoder[int] }
