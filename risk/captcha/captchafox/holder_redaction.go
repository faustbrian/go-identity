package captchafox

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/risk/captcha"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (*wireVerifier) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "captchafox.wireVerifier(redacted)")
}
func (*wireVerifier) LogValue() slog.Value {
	return slog.StringValue("captchafox.wireVerifier(redacted)")
}
func (*wireVerifier) MarshalJSON() ([]byte, error) { return nil, captcha.ErrInvalidRequest }
func (*wireVerifier) MarshalText() ([]byte, error) { return nil, captcha.ErrInvalidRequest }
