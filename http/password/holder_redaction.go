package passwordhttp

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/password"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (requiredChangeHTTPAttempt) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordhttp.requiredChangeHTTPAttempt(redacted)")
}
func (requiredChangeHTTPAttempt) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.requiredChangeHTTPAttempt(redacted)")
}
func (requiredChangeHTTPAttempt) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (requiredChangeHTTPAttempt) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
