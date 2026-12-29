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

func (managedBrowserInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedBrowserInput(redacted)")
}
func (managedBrowserInput) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedBrowserInput(redacted)")
}
func (managedBrowserInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedBrowserInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedConnectionDeleteInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedConnectionDeleteInput(redacted)")
}
func (managedConnectionDeleteInput) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedConnectionDeleteInput(redacted)")
}
func (managedConnectionDeleteInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedConnectionDeleteInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedConnectionReconcileInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedConnectionReconcileInput(redacted)")
}
func (managedConnectionReconcileInput) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedConnectionReconcileInput(redacted)")
}
func (managedConnectionReconcileInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedConnectionReconcileInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedCreateInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedCreateInput(redacted)")
}
func (managedCreateInput) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedCreateInput(redacted)")
}
func (managedCreateInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedCreateInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedDeleteResponse) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedDeleteResponse(redacted)")
}
func (managedDeleteResponse) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedDeleteResponse(redacted)")
}
func (managedMappingUpdateInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedMappingUpdateInput(redacted)")
}
func (managedMappingUpdateInput) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedMappingUpdateInput(redacted)")
}
func (managedMappingUpdateInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedMappingUpdateInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedReadInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedReadInput(redacted)")
}
func (managedReadInput) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedReadInput(redacted)")
}
func (managedReadInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedReadInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedRotationInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedRotationInput(redacted)")
}
func (managedRotationInput) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedRotationInput(redacted)")
}
func (managedRotationInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedRotationInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedRotationResponse) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedRotationResponse(redacted)")
}
func (managedRotationResponse) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedRotationResponse(redacted)")
}
func (managedSearchWireProfile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedSearchWireProfile(redacted)")
}
func (managedSearchWireProfile) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedSearchWireProfile(redacted)")
}
func (managedTokenRevokeCookieInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedTokenRevokeCookieInput(redacted)")
}
func (managedTokenRevokeCookieInput) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedTokenRevokeCookieInput(redacted)")
}
func (managedTokenRevokeCookieInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedTokenRevokeCookieInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedTokenRevokeInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimhttp.managedTokenRevokeInput(redacted)")
}
func (managedTokenRevokeInput) LogValue() slog.Value {
	return slog.StringValue("scimhttp.managedTokenRevokeInput(redacted)")
}
func (managedTokenRevokeInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (managedTokenRevokeInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
