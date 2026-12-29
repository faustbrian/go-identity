package oauthhttp

import (
	"fmt"
	identityhttp "github.com/faustbrian/go-identity/http"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x AccountUnlinkInput) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x LogoutStartInput) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapAssertionHTTPInput) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapCallbackHTTPInput) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapLinkSession) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x OneTapRedirectCallbackHTTPInput) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x ProviderAccessTokenInput) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderInfoInput) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderRefreshInput) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x formPostCallbackState) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (formPostCallbackState) MarshalJSON() ([]byte, error)   { return nil, identityhttp.ErrInvalidInput }
func (x formPostCallbackState) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x linkTokenState) LogValue() slog.Value                { return slog.StringValue(fmt.Sprint(x)) }
func (linkTokenState) MarshalJSON() ([]byte, error)          { return nil, identityhttp.ErrInvalidInput }
func (x linkTokenState) MarshalText() ([]byte, error)        { return x.MarshalJSON() }
func (x popupCompleteState) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (popupCompleteState) MarshalJSON() ([]byte, error)      { return nil, identityhttp.ErrInvalidInput }
func (x popupCompleteState) MarshalText() ([]byte, error)    { return x.MarshalJSON() }
func (x sharedCallbackState) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (sharedCallbackState) MarshalJSON() ([]byte, error)     { return nil, identityhttp.ErrInvalidInput }
func (x sharedCallbackState) MarshalText() ([]byte, error)   { return x.MarshalJSON() }
func (x signinTokenState) LogValue() slog.Value              { return slog.StringValue(fmt.Sprint(x)) }
func (signinTokenState) MarshalJSON() ([]byte, error)        { return nil, identityhttp.ErrInvalidInput }
func (x signinTokenState) MarshalText() ([]byte, error)      { return x.MarshalJSON() }
