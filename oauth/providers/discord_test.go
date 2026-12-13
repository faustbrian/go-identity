package providers_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/providers"
)

func discordConfig() providers.DiscordConfig {
	return providers.DiscordConfig{Version: 1, ClientID: "registered-discord-client", ClientSecret: []byte("test-only-discord-secret"), RedirectURI: "https://application.example/discord/callback"}
}

func TestDiscordBrowserAuthorizationAndIssuerBoundCallback(t *testing.T) {
	provider, err := providers.NewDiscord(discordConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, err := oauth.NewProviderRegistry(provider); err != nil {
		t.Fatal("Discord builder did not produce a native-registerable owner", err)
	}
	verifier, err := oauth.NewPKCEVerifier([]byte(strings.Repeat("v", 64)))
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Destroy()
	state := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	authorization, err := provider.Authorization(context.Background(), oauth.AuthorizationParameters{State: state, PKCEChallenge: verifier.Challenge()})
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := url.Parse(authorization.URL())
	if err != nil {
		t.Fatal(err)
	}
	query := endpoint.Query()
	if endpoint.Scheme+"://"+endpoint.Host+endpoint.Path != "https://discord.com/api/oauth2/authorize" || query.Get("scope") != "identify" || query.Get("response_type") != "code" || query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") != verifier.Challenge() || query.Get("redirect_uri") != discordConfig().RedirectURI || query.Get("state") != state || query.Has("nonce") {
		t.Fatal("Discord authorization changed the closed identify-only code/query/S256 selection")
	}
	facts := provider.OAuth2Profile()
	if facts.Details.SubjectEncoding != oauth.OAuth2DiscordSnowflakeSubject || facts.Details.SubjectClaim != "id" || facts.Details.UserInfoEndpoint != "https://discord.com/api/v10/users/@me" || facts.Profile.ClientAuthentication != oauth.ClientSecretPost || facts.Profile.TokenEndpoint != "https://discord.com/api/oauth2/token" || facts.Profile.Issuer != "https://discord.com" || provider.OAuth2TokenPolicy() != oauth.OAuth2DiscordOAuthAppPolicy {
		t.Fatal("Discord native facts lost the exact metadata and string Snowflake contract")
	}
	for _, outcome := range []string{"code=original-code", "error=access_denied"} {
		raw := outcome + "&state=" + state + "&iss=https%3A%2F%2Fdiscord.com"
		callback, err := oauth.ParseOAuth2QueryCallbackWithPolicy(t.Context(), raw, facts.Profile.RedirectURI, facts, provider.OAuth2TokenPolicy())
		if err != nil || callback.OAuth2TokenPolicy() != oauth.OAuth2DiscordOAuthAppPolicy {
			t.Fatal("Discord callback did not retain the selected native policy", err)
		}
		callback.Destroy()
		for _, changed := range []string{outcome + "&state=" + state, raw + "&iss=https%3A%2F%2Fdiscord.com", strings.ReplaceAll(raw, "discord.com", "attacker.example")} {
			if _, err := oauth.ParseOAuth2QueryCallbackWithPolicy(t.Context(), changed, facts.Profile.RedirectURI, facts, provider.OAuth2TokenPolicy()); err == nil {
				t.Fatal("Discord success or denial accepted an absent, duplicate or substituted issuer")
			}
		}
	}
	facts.Profile.Scopes[0] = "email"
	if !slices.Equal(provider.OAuth2Profile().Profile.Scopes, []string{"identify"}) {
		t.Fatal("caller mutated the provider's immutable scopes")
	}
}

func TestDiscordInvalidConfigurationAndSecretRedaction(t *testing.T) {
	for name, mutate := range map[string]func(*providers.DiscordConfig){
		"zero version":      func(c *providers.DiscordConfig) { c.Version = 0 },
		"missing client":    func(c *providers.DiscordConfig) { c.ClientID = "" },
		"missing secret":    func(c *providers.DiscordConfig) { c.ClientSecret = nil },
		"insecure callback": func(c *providers.DiscordConfig) { c.RedirectURI = "http://application.example/discord/callback" },
		"callback query":    func(c *providers.DiscordConfig) { c.RedirectURI += "?provider=discord" },
	} {
		t.Run(name, func(t *testing.T) {
			config := discordConfig()
			mutate(&config)
			if provider, err := providers.NewDiscord(config); provider != nil || !errors.Is(err, providers.ErrDiscordConfiguration) {
				t.Fatal("invalid Discord configuration produced a usable provider")
			}
		})
	}
	config := discordConfig()
	if raw, err := json.Marshal(config); len(raw) != 0 || err == nil {
		t.Fatal("Discord startup configuration serialized")
	}
	if raw, err := config.MarshalText(); len(raw) != 0 || !errors.Is(err, providers.ErrDiscordConfiguration) {
		t.Fatal("Discord startup configuration serialized as text")
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(format, config), string(config.ClientSecret)) {
			t.Fatal("Discord startup formatting exposed client credentials")
		}
	}
}

func ExampleNewDiscord() {
	provider, err := providers.NewDiscord(providers.DiscordConfig{Version: 1, ClientID: "registered-client", ClientSecret: []byte("example-only-secret"), RedirectURI: "https://application.example/discord/callback"})
	if err != nil {
		panic(err)
	}
	defer provider.Close()
	fmt.Println(provider.ID())
	// Output: discord
}
