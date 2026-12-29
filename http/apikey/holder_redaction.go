package apikeyhttp

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/apikey"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (commandResponse) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikeyhttp.commandResponse(redacted)")
}
func (commandResponse) LogValue() slog.Value {
	return slog.StringValue("apikeyhttp.commandResponse(redacted)")
}
func (input) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikeyhttp.input(redacted)")
}
func (input) LogValue() slog.Value {
	return slog.StringValue("apikeyhttp.input(redacted)")
}
func (input) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (input) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (metadataInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikeyhttp.metadataInput(redacted)")
}
func (metadataInput) LogValue() slog.Value {
	return slog.StringValue("apikeyhttp.metadataInput(redacted)")
}
func (metadataInput) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (metadataInput) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
