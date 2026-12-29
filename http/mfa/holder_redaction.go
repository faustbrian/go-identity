package mfahttp

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/session"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (factorUpdateHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.factorUpdateHTTPState(redacted)")
}
func (factorUpdateHTTPState) LogValue() slog.Value {
	return slog.StringValue("mfahttp.factorUpdateHTTPState(redacted)")
}
func (factorUpdateHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (factorUpdateHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (input) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.input(redacted)")
}
func (input) LogValue() slog.Value {
	return slog.StringValue("mfahttp.input(redacted)")
}
func (input) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (input) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (otpSendInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.otpSendInput(redacted)")
}
func (otpSendInput) LogValue() slog.Value {
	return slog.StringValue("mfahttp.otpSendInput(redacted)")
}
func (otpSendInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (otpSendInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (otpStepUpState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.otpStepUpState(redacted)")
}
func (otpStepUpState) LogValue() slog.Value {
	return slog.StringValue("mfahttp.otpStepUpState(redacted)")
}
func (otpStepUpState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (otpStepUpState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyStepUpState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.securityKeyStepUpState(redacted)")
}
func (securityKeyStepUpState) LogValue() slog.Value {
	return slog.StringValue("mfahttp.securityKeyStepUpState(redacted)")
}
func (securityKeyStepUpState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyStepUpState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
