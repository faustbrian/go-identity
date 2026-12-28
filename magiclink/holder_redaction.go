package magiclink

import (
	"fmt"
	"io"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (Inspector) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "magiclink.Inspector(redacted)")
}
func (Inspector) LogValue() slog.Value { return slog.StringValue("magiclink.Inspector(redacted)") }
func (Inspector) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "magiclink_serialization"}
}
func (Inspector) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "magiclink_serialization"}
}
