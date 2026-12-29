package sessionhttp

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/session"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (deletionConfirmIngress) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.deletionConfirmIngress(redacted)")
}
func (deletionConfirmIngress) LogValue() slog.Value {
	return slog.StringValue("sessionhttp.deletionConfirmIngress(redacted)")
}
func (deletionConfirmIngress) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (deletionConfirmIngress) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (deletionRequestIngress) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.deletionRequestIngress(redacted)")
}
func (deletionRequestIngress) LogValue() slog.Value {
	return slog.StringValue("sessionhttp.deletionRequestIngress(redacted)")
}
func (deletionRequestIngress) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (deletionRequestIngress) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (deletionRequestResponse) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.deletionRequestResponse(redacted)")
}
func (deletionRequestResponse) LogValue() slog.Value {
	return slog.StringValue("sessionhttp.deletionRequestResponse(redacted)")
}
func (privacyExportRequestIngress) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.privacyExportRequestIngress(redacted)")
}
func (privacyExportRequestIngress) LogValue() slog.Value {
	return slog.StringValue("sessionhttp.privacyExportRequestIngress(redacted)")
}
func (privacyExportRequestIngress) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (privacyExportRequestIngress) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (transferResponse) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.transferResponse(redacted)")
}
func (transferResponse) LogValue() slog.Value {
	return slog.StringValue("sessionhttp.transferResponse(redacted)")
}
