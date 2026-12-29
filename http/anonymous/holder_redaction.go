package anonymoushttp

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/anonymous"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (signinState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "anonymoushttp.signinState(redacted)")
}
func (signinState) LogValue() slog.Value {
	return slog.StringValue("anonymoushttp.signinState(redacted)")
}
func (signinState) MarshalJSON() ([]byte, error) {
	return nil, anonymous.ErrDisclosure
}
func (signinState) MarshalText() ([]byte, error) {
	return nil, anonymous.ErrDisclosure
}
func (upgradeState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "anonymoushttp.upgradeState(redacted)")
}
func (upgradeState) LogValue() slog.Value {
	return slog.StringValue("anonymoushttp.upgradeState(redacted)")
}
func (upgradeState) MarshalJSON() ([]byte, error) {
	return nil, anonymous.ErrDisclosure
}
func (upgradeState) MarshalText() ([]byte, error) {
	return nil, anonymous.ErrDisclosure
}
