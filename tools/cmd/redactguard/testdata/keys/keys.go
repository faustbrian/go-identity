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
