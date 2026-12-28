package oauthhttp

import (
	"fmt"
	"io"
	"log/slog"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (oneTapCallbackState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.oneTapCallbackState(redacted)")
}
func (oneTapCallbackState) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.oneTapCallbackState(redacted)")
}
func (oneTapCallbackState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (oneTapCallbackState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (oneTapRedirectCallbackState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.oneTapRedirectCallbackState(redacted)")
}
func (oneTapRedirectCallbackState) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.oneTapRedirectCallbackState(redacted)")
}
func (oneTapRedirectCallbackState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (oneTapRedirectCallbackState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
