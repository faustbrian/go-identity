package password

import (
	"fmt"
	"io"
	"log/slog"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (CredentialVerifier) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "password.CredentialVerifier(redacted)")
}
func (CredentialVerifier) LogValue() slog.Value {
	return slog.StringValue("password.CredentialVerifier(redacted)")
}
func (CredentialVerifier) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CredentialVerifier) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (passwordWork) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "password.passwordWork(redacted)")
}
func (passwordWork) LogValue() slog.Value         { return slog.StringValue("password.passwordWork(redacted)") }
func (passwordWork) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (passwordWork) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (resetProfileState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "password.resetProfileState(redacted)")
}
func (resetProfileState) LogValue() slog.Value {
	return slog.StringValue("password.resetProfileState(redacted)")
}
func (resetProfileState) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (resetProfileState) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
