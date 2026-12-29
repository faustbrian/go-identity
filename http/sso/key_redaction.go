package ssohttp

import (
	"fmt"
	"github.com/faustbrian/go-identity/session"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x BreakGlassIssueBrowser) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x DirectoryBrowser) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x EnforcementUpdateBrowser) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderCredentialsRotateBrowser) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x ProviderDeleteBrowser) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderDisableBrowser) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderEnableBrowser) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderInventoryBrowser) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderLogoutStartRequest) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderRegisterOIDCBrowser) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderUpdateBrowser) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x SigninBrowser) LogValue() slog.Value               { return slog.StringValue(fmt.Sprint(x)) }
func (x samlACSState) LogValue() slog.Value                { return slog.StringValue(fmt.Sprint(x)) }
func (samlACSState) MarshalJSON() ([]byte, error)          { return nil, session.ErrSecretSerialization }
func (x samlACSState) MarshalText() ([]byte, error)        { return x.MarshalJSON() }
func (x samlIDPState) LogValue() slog.Value                { return slog.StringValue(fmt.Sprint(x)) }
func (samlIDPState) MarshalJSON() ([]byte, error)          { return nil, session.ErrSecretSerialization }
func (x samlIDPState) MarshalText() ([]byte, error)        { return x.MarshalJSON() }
func (x samlStartState) LogValue() slog.Value              { return slog.StringValue(fmt.Sprint(x)) }
func (samlStartState) MarshalJSON() ([]byte, error)        { return nil, session.ErrSecretSerialization }
func (x samlStartState) MarshalText() ([]byte, error)      { return x.MarshalJSON() }
