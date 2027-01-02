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

func (accountUnlinkState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.accountUnlinkState(redacted)")
}
func (accountUnlinkState) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.accountUnlinkState(redacted)")
}
func (accountUnlinkState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (accountUnlinkState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (logoutStartState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.logoutStartState(redacted)")
}
func (logoutStartState) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.logoutStartState(redacted)")
}
func (logoutStartState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (logoutStartState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (oneTapCallbackDelivery) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.oneTapCallbackDelivery(redacted)")
}
func (oneTapCallbackDelivery) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.oneTapCallbackDelivery(redacted)")
}
func (oneTapCallbackDelivery) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (oneTapCallbackDelivery) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (providerAccessTokenState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.providerAccessTokenState(redacted)")
}
func (providerAccessTokenState) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.providerAccessTokenState(redacted)")
}
func (providerAccessTokenState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (providerAccessTokenState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (providerInfoState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.providerInfoState(redacted)")
}
func (providerInfoState) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.providerInfoState(redacted)")
}
func (providerInfoState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (providerInfoState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (providerRefreshState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.providerRefreshState(redacted)")
}
func (providerRefreshState) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.providerRefreshState(redacted)")
}
func (providerRefreshState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (providerRefreshState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (requestState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.requestState(redacted)")
}
func (requestState) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.requestState(redacted)")
}
func (requestState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (requestState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (signinStartState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.signinStartState(redacted)")
}
func (signinStartState) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.signinStartState(redacted)")
}
func (signinStartState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (signinStartState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (formPostLinkCallbackState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthhttp.formPostLinkCallbackState(redacted)")
}
func (formPostLinkCallbackState) LogValue() slog.Value {
	return slog.StringValue("oauthhttp.formPostLinkCallbackState(redacted)")
}
func (formPostLinkCallbackState) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (formPostLinkCallbackState) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
