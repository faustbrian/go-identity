package providers

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x AppleSigningKeyEnvelope) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x Auth0Config) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x CatalogConfig) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x CatalogImpl) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x DiscordConfig) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x GitHubConfig) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x GitLabConfig) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x GoogleConfig) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x KeycloakConfig) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }

// Services and states below now redact by value as well as by pointer.
func (x AppleClientSecretSigner) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (AppleClientSecretSigner) MarshalJSON() ([]byte, error)   { return nil, AppleClientSecretUseError{} }
func (x AppleClientSecretSigner) MarshalText() ([]byte, error) { return x.MarshalJSON() }
