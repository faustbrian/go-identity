package mfa

import (
	"fmt"
	"io"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (continuationBrowserInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfa.continuationBrowserInput(redacted)")
}
func (continuationBrowserInput) LogValue() slog.Value {
	return slog.StringValue("mfa.continuationBrowserInput(redacted)")
}
func (continuationBrowserInput) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (continuationBrowserInput) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
