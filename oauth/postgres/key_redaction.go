package postgres

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x KeyedUnlinkRequest) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x LinkServiceConfig) LogValue() slog.Value              { return slog.StringValue(fmt.Sprint(x)) }
func (x LogoutBrowser) LogValue() slog.Value                  { return slog.StringValue(fmt.Sprint(x)) }
func (x LogoutServiceConfig) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapAssertionCallbackRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapCallbackRequest) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapLinkCallbackRequest) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapLinkStartRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapRedirectCallbackRequest) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapStartConfig) LogValue() slog.Value              { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapStartConfig) MarshalText() ([]byte, error)      { return x.MarshalJSON() }
func (x ProviderAccessTokenRequest) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderInfoRequest) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderRefreshRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x ProxyForwardConfig) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x ProxyPreviewBindRequest) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x ReauthenticationCallbackRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x ReauthenticationConfig) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x ReauthenticationStartRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x SigninMFAConfig) LogValue() slog.Value              { return slog.StringValue(fmt.Sprint(x)) }
func (x SigninServiceConfig) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x UnlinkRequest) LogValue() slog.Value                { return slog.StringValue(fmt.Sprint(x)) }
func (x rpVerifierCustody) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x rpVerifierKeyConfig) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
