package otphttp

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/otp"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (passwordResetInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "otphttp.passwordResetInput(redacted)")
}
func (passwordResetInput) LogValue() slog.Value {
	return slog.StringValue("otphttp.passwordResetInput(redacted)")
}
func (passwordResetInput) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (passwordResetInput) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (sendInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "otphttp.sendInput(redacted)")
}
func (sendInput) LogValue() slog.Value {
	return slog.StringValue("otphttp.sendInput(redacted)")
}
func (sendInput) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (sendInput) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
