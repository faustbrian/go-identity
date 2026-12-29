package ssohttp

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/session"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (breakGlassIssueHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.breakGlassIssueHTTPState(redacted)")
}
func (breakGlassIssueHTTPState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.breakGlassIssueHTTPState(redacted)")
}
func (breakGlassIssueHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (breakGlassIssueHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (directoryHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.directoryHTTPState(redacted)")
}
func (directoryHTTPState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.directoryHTTPState(redacted)")
}
func (directoryHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (directoryHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (domainHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.domainHTTPState(redacted)")
}
func (domainHTTPState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.domainHTTPState(redacted)")
}
func (domainHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (domainHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (enforcementRecoveryExclusionHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.enforcementRecoveryExclusionHTTPState(redacted)")
}
func (enforcementRecoveryExclusionHTTPState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.enforcementRecoveryExclusionHTTPState(redacted)")
}
func (enforcementRecoveryExclusionHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (enforcementRecoveryExclusionHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (enforcementUpdateHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.enforcementUpdateHTTPState(redacted)")
}
func (enforcementUpdateHTTPState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.enforcementUpdateHTTPState(redacted)")
}
func (enforcementUpdateHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (enforcementUpdateHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (oauth2SigninCallbackState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.oauth2SigninCallbackState(redacted)")
}
func (oauth2SigninCallbackState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.oauth2SigninCallbackState(redacted)")
}
func (oauth2SigninCallbackState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (oauth2SigninCallbackState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerCredentialsRotateHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.providerCredentialsRotateHTTPState(redacted)")
}
func (providerCredentialsRotateHTTPState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.providerCredentialsRotateHTTPState(redacted)")
}
func (providerCredentialsRotateHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerCredentialsRotateHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerDeleteHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.providerDeleteHTTPState(redacted)")
}
func (providerDeleteHTTPState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.providerDeleteHTTPState(redacted)")
}
func (providerDeleteHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerDeleteHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerDisableHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.providerDisableHTTPState(redacted)")
}
func (providerDisableHTTPState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.providerDisableHTTPState(redacted)")
}
func (providerDisableHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerDisableHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerEnableHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.providerEnableHTTPState(redacted)")
}
func (providerEnableHTTPState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.providerEnableHTTPState(redacted)")
}
func (providerEnableHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerEnableHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerInventoryState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.providerInventoryState(redacted)")
}
func (providerInventoryState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.providerInventoryState(redacted)")
}
func (providerInventoryState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerInventoryState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerLogoutStartState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.providerLogoutStartState(redacted)")
}
func (providerLogoutStartState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.providerLogoutStartState(redacted)")
}
func (providerLogoutStartState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerLogoutStartState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerRegistrationHTTPState[T]) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.providerRegistrationHTTPState(redacted)")
}
func (providerRegistrationHTTPState[T]) LogValue() slog.Value {
	return slog.StringValue("ssohttp.providerRegistrationHTTPState(redacted)")
}
func (providerRegistrationHTTPState[T]) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerRegistrationHTTPState[T]) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerUpdateHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.providerUpdateHTTPState(redacted)")
}
func (providerUpdateHTTPState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.providerUpdateHTTPState(redacted)")
}
func (providerUpdateHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerUpdateHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (signinCallbackState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.signinCallbackState(redacted)")
}
func (signinCallbackState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.signinCallbackState(redacted)")
}
func (signinCallbackState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (signinCallbackState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (signinStartState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "ssohttp.signinStartState(redacted)")
}
func (signinStartState) LogValue() slog.Value {
	return slog.StringValue("ssohttp.signinStartState(redacted)")
}
func (signinStartState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (signinStartState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
