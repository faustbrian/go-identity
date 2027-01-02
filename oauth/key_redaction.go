package oauth

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x AppleCredential) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x CallbackRequest) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x FormPostCallbackRequest) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x FormPostLinkCompleteRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x GoogleCredential) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x LinkStartRequest) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x LinkStartResult) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x LinkTokenRequest) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuth2UserInfoConfig) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x OIDCConfig) LogValue() slog.Value                  { return slog.StringValue(fmt.Sprint(x)) }
func (x PopupAcknowledgement) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x PopupCompleteRequest) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x SignedAssertion) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x SigninCallbackRequest) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x SigninStartRequest) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x SigninStartResult) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x SigninTokenRequest) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x TokenBytes) LogValue() slog.Value                  { return slog.StringValue(fmt.Sprint(x)) }
func (x TokenCredential) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
