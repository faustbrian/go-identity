package postgres

import (
	"context"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
)

func nativeDiscordRefreshMetadata(t *testing.T, version uint64) (*LinkService, rpPreparedTokenSet) {
	t.Helper()
	provider, err := oauth.NewOAuth2UserInfoProviderWithPolicy(oauth.OAuth2UserInfoConfig{
		ID: "discord", Version: 1, Issuer: "https://discord.com",
		AuthorizationEndpoint: "https://discord.com/api/oauth2/authorize", TokenEndpoint: "https://discord.com/api/oauth2/token",
		UserInfoEndpoint: "https://discord.com/api/v10/users/@me", RedirectURI: "https://app.example/discord/callback",
		ClientID: "native-discord-client", ClientSecret: []byte("synthetic-discord-client-secret"), ClientAuthentication: oauth.ClientSecretPost,
		Scopes: []string{"identify"}, SubjectClaim: "id", SubjectEncoding: oauth.OAuth2DiscordSnowflakeSubject,
	}, oauth.OAuth2DiscordOAuthAppPolicy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	s, binding, tokens := rpVaultFixture(t, true)
	tokens.Destroy()
	profile := provider.OAuth2Profile()
	s.profiles = map[string]oauth.ProviderProfile{provider.ID(): profile.Profile}
	s.oauth2Profiles = map[string]oauth.OAuth2UserInfoDetails{provider.ID(): profile.Details}
	s.oauth2TokenPolicies = map[string]oauth.OAuth2TokenPolicy{provider.ID(): oauth.OAuth2DiscordOAuthAppPolicy}
	binding.ProviderID, binding.Issuer, binding.ClientID, binding.ConfigurationVersion = provider.ID(), profile.Profile.Issuer, profile.Profile.ClientID, profile.Profile.Version
	binding.SocialLinkVersion += version - 1
	now := time.Date(2026, 12, 13, 12, 0, 0, 123456789, time.UTC)
	schema := uint8(1)
	if version > 1 {
		schema = 2
	}
	return s, rpPreparedTokenSet{Schema: schema, Binding: binding, Version: version, SocialConnectionVersion: version,
		RequestedScopes: []string{"identify"}, GrantedScopes: []string{"identify"}, ScopeReported: true,
		ReceivedAt: now, AccessExpiresAt: now.Add(time.Hour)}
}

func TestStoredDiscordRefreshMetadataAdmitsExactSelectedGrantAndSuccessors(t *testing.T) {
	for _, version := range []uint64{1, 2, 3} {
		t.Run("v"+strconv.FormatUint(version, 10), func(t *testing.T) {
			service, stored := nativeDiscordRefreshMetadata(t, version)
			profile, err := service.storedProviderRefreshMetadata(stored)
			if err != nil || profile.ID != "discord" || !slices.Equal(profile.Scopes, []string{"identify"}) {
				t.Fatal("explicit bounded Discord identify grant was not admitted", err)
			}
		})
	}
}

func TestStoredDiscordRefreshMetadataRejectsChangedSelectionAndAuthority(t *testing.T) {
	for name, mutate := range map[string]func(*LinkService, *rpPreparedTokenSet){
		"unselected policy": func(s *LinkService, _ *rpPreparedTokenSet) { s.oauth2TokenPolicies = nil },
		"different policy": func(s *LinkService, _ *rpPreparedTokenSet) {
			s.oauth2TokenPolicies["discord"] = oauth.OAuth2GitHubOAuthAppPolicy
		},
		"different resource": func(s *LinkService, _ *rpPreparedTokenSet) {
			details := s.oauth2Profiles["discord"]
			details.UserInfoEndpoint = "https://discord.com/api/v9/users/@me"
			s.oauth2Profiles["discord"] = details
		},
		"changed configuration": func(_ *LinkService, p *rpPreparedTokenSet) { p.Binding.ConfigurationVersion++ },
		"absent expiry":         func(_ *LinkService, p *rpPreparedTokenSet) { p.AccessExpiresAt = time.Time{} },
		"scope not explicit":    func(_ *LinkService, p *rpPreparedTokenSet) { p.ScopeReported = false },
		"different grant":       func(_ *LinkService, p *rpPreparedTokenSet) { p.RequestedScopes = []string{"email"} },
		"expanded access":       func(_ *LinkService, p *rpPreparedTokenSet) { p.GrantedScopes = []string{"identify", "email"} },
		"connection version":    func(_ *LinkService, p *rpPreparedTokenSet) { p.SocialConnectionVersion++ },
	} {
		for _, version := range []uint64{1, 2} {
			t.Run(name+"/v"+strconv.FormatUint(version, 10), func(t *testing.T) {
				service, stored := nativeDiscordRefreshMetadata(t, version)
				mutate(service, &stored)
				if _, err := service.storedProviderRefreshMetadata(stored); err == nil {
					t.Fatal("changed Discord selection or stored grant authority was admitted")
				}
				grant, err := service.openStoredProviderRefresh(context.Background(), stored)
				grant.Destroy()
				if err == nil {
					t.Fatal("invalid stored metadata released refresh custody")
				}
			})
		}
	}
}
