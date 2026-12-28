package scimhttp

import (
	"fmt"
	"io"
	"log/slog"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (managedDeleteConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedDeleteConfig(redacted)")
}
func (managedDeleteConfig) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedDeleteConfig(redacted)")
}
func (managedDeleteConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedDeleteConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedGroupsConditionalConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedGroupsConditionalConfig(redacted)")
}
func (managedGroupsConditionalConfig) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedGroupsConditionalConfig(redacted)")
}
func (managedGroupsConditionalConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedGroupsConditionalConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedSearchTransportConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedSearchTransportConfig(redacted)")
}
func (managedSearchTransportConfig) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedSearchTransportConfig(redacted)")
}
func (managedSearchTransportConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedSearchTransportConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
