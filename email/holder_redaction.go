package email

import (
	"fmt"
	"io"
	"log/slog"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (registrationVerificationPolicy) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "email.registrationVerificationPolicy(redacted)")
}
func (registrationVerificationPolicy) LogValue() slog.Value {
	return slog.StringValue("email.registrationVerificationPolicy(redacted)")
}
func (registrationVerificationPolicy) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (registrationVerificationPolicy) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
