package passkeyhttp

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/session"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (deleteState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passkeyhttp.deleteState(redacted)")
}
func (deleteState) LogValue() slog.Value {
	return slog.StringValue("passkeyhttp.deleteState(redacted)")
}
func (deleteState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (deleteState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (registrationState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passkeyhttp.registrationState(redacted)")
}
func (registrationState) LogValue() slog.Value {
	return slog.StringValue("passkeyhttp.registrationState(redacted)")
}
func (registrationState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (registrationState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (updateState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passkeyhttp.updateState(redacted)")
}
func (updateState) LogValue() slog.Value {
	return slog.StringValue("passkeyhttp.updateState(redacted)")
}
func (updateState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (updateState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
