package oauthserverhttp

import (
	"fmt"
	oauth "github.com/faustbrian/go-oauth-server"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x clientCreateInput) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x clientDeleteInput) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x clientPublicReadInput) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x clientReadInput) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x clientRotateSecretInput) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x clientUpdateInput) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x consentMutationInput) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x consentReadInput) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x deviceConsentInput) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x dynamicRegistrationInput) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x humanAuthorizationInput) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x logoutBrowserInput) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (logoutBrowserInput) MarshalJSON() ([]byte, error)   { return nil, oauth.ErrInvalidRequest }
func (x logoutBrowserInput) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x oidcReadInput) LogValue() slog.Value              { return slog.StringValue(fmt.Sprint(x)) }
