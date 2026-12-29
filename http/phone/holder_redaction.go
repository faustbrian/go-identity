package phonehttp

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/phone"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (passwordResetInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "phonehttp.passwordResetInput(redacted)")
}
func (passwordResetInput) LogValue() slog.Value {
	return slog.StringValue("phonehttp.passwordResetInput(redacted)")
}
func (passwordResetInput) MarshalJSON() ([]byte, error) {
	return nil, phone.ErrVerificationDisclosure
}
func (passwordResetInput) MarshalText() ([]byte, error) {
	return nil, phone.ErrVerificationDisclosure
}
func (verificationState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "phonehttp.verificationState(redacted)")
}
func (verificationState) LogValue() slog.Value {
	return slog.StringValue("phonehttp.verificationState(redacted)")
}
func (verificationState) MarshalJSON() ([]byte, error) {
	return nil, phone.ErrVerificationDisclosure
}
func (verificationState) MarshalText() ([]byte, error) {
	return nil, phone.ErrVerificationDisclosure
}
