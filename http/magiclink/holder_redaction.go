package magiclinkhttp

import (
	"fmt"
	"io"
	"log/slog"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (consumeState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "magiclinkhttp.consumeState(redacted)")
}
func (consumeState) LogValue() slog.Value {
	return slog.StringValue("magiclinkhttp.consumeState(redacted)")
}
func (consumeState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (consumeState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (requestState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "magiclinkhttp.requestState(redacted)")
}
func (requestState) LogValue() slog.Value {
	return slog.StringValue("magiclinkhttp.requestState(redacted)")
}
func (requestState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (requestState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
