package oauth_test

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/faustbrian/go-identity/oauth"
)

func discordOAuth2Config() oauth.OAuth2UserInfoConfig {
	return oauth.OAuth2UserInfoConfig{
		ID: "discord", Version: 1, Issuer: "https://discord.com",
		AuthorizationEndpoint: "https://discord.com/api/oauth2/authorize",
		TokenEndpoint:         "https://discord.com/api/oauth2/token",
		UserInfoEndpoint:      "https://discord.com/api/v10/users/@me",
		ClientID:              "registered-client", ClientSecret: []byte("test-only-client-secret"),
		ClientAuthentication: oauth.ClientSecretPost, RedirectURI: "https://app.example/discord/callback",
		Scopes: []string{"identify"}, SubjectClaim: "id", SubjectEncoding: oauth.OAuth2DiscordSnowflakeSubject,
	}
}

func TestDiscordSelectedPolicyRequiresOriginalIssuerAndCallbackRoute(t *testing.T) {
	ctx := t.Context()
	config := discordOAuth2Config()
	if provider, err := oauth.NewOAuth2UserInfoProvider(config); err == nil {
		provider.Close()
		t.Fatal("default OAuth2 accepted the Discord subject contract")
	}
	provider, err := oauth.NewOAuth2UserInfoProviderWithPolicy(config, oauth.OAuth2DiscordOAuthAppPolicy)
	if err != nil {
		t.Fatal("select Discord OAuth2 with the documented configuration", err)
	}
	defer provider.Close()
	if _, err := oauth.NewProviderRegistry(provider); err != nil {
		t.Fatal("selected provider not usable by the social registry", err)
	}
	state := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, outcome := range []struct {
		query   string
		success bool
	}{{query: "code=test-only-code", success: true}, {query: "error=access_denied"}} {
		query := outcome.query + "&state=" + state + "&iss=" + url.QueryEscape(config.Issuer)
		callback, err := oauth.ParseOAuth2QueryCallbackWithPolicy(ctx, query, config.RedirectURI, provider.OAuth2Profile(), oauth.OAuth2DiscordOAuthAppPolicy)
		_, success := callback.Input()
		if err != nil || callback.OAuth2TokenPolicy() != oauth.OAuth2DiscordOAuthAppPolicy || success != outcome.success || callback.Denied() == outcome.success {
			t.Fatal("issuer-bound Discord callback did not retain the selected outcome", err)
		}
		callback.Destroy()
	}
	validStart := "code=test-only-code&state=" + state
	for _, test := range []struct{ name, query, route string }{
		{"missing issuer", validStart, config.RedirectURI},
		{"different issuer", validStart + "&iss=https%3A%2F%2Fexample.invalid", config.RedirectURI},
		{"changed issuer spelling", validStart + "&iss=https%3A%2F%2Fdiscord.com%2F", config.RedirectURI},
		{"duplicate issuer", validStart + "&iss=https%3A%2F%2Fdiscord.com&iss=https%3A%2F%2Fdiscord.com", config.RedirectURI},
		{"different callback route", validStart + "&iss=https%3A%2F%2Fdiscord.com", "https://app.example/other/callback"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if callback, err := oauth.ParseOAuth2QueryCallbackWithPolicy(t.Context(), test.query, test.route, provider.OAuth2Profile(), oauth.OAuth2DiscordOAuthAppPolicy); err == nil {
				callback.Destroy()
				t.Fatal("Discord callback accepted a changed binding")
			}
		})
	}
}

func TestDiscordSelectedPolicyDoesNotAdmitDifferentConfiguration(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*oauth.OAuth2UserInfoConfig)
	}{
		{"different token endpoint", func(config *oauth.OAuth2UserInfoConfig) { config.TokenEndpoint += "/alternate" }},
		{"different resource API version", func(config *oauth.OAuth2UserInfoConfig) {
			config.UserInfoEndpoint = "https://discord.com/api/v9/users/@me"
		}},
		{"unselected scope", func(config *oauth.OAuth2UserInfoConfig) { config.Scopes = append(config.Scopes, "email") }},
		{"generic string subject", func(config *oauth.OAuth2UserInfoConfig) { config.SubjectEncoding = oauth.OAuth2StringSubject }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := discordOAuth2Config()
			test.mutate(&config)
			if provider, err := oauth.NewOAuth2UserInfoProviderWithPolicy(config, oauth.OAuth2DiscordOAuthAppPolicy); err == nil {
				provider.Close()
				t.Fatal("closed Discord policy accepted a different provider profile")
			}
		})
	}
}
