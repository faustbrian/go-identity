package providers

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/faustbrian/go-identity/oauth"
)

// ErrDiscordConfiguration rejects startup configuration without exposing
// credentials, endpoint values or collaborator diagnostics.
var ErrDiscordConfiguration = errors.New("providers: invalid Discord configuration")

// DiscordConfig selects the confidential Discord OAuth2 browser profile.
// Endpoints, scopes, subject encoding and token policy are not overridable.
// Version changes with configuration. RedirectURI must be registered exclusively
// for this provider. ClientSecret is copied; the caller clears its source.
// Clock/HTTPClient remain borrowed concurrent-safe collaborators. The provider
// owns a transport clone, starts no goroutine and uses the root owner's bounded
// defaults for zero limits.
type DiscordConfig struct {
	Version                     uint64
	ClientID, RedirectURI       string
	ClientSecret                []byte
	Clock                       oauth.Clock
	HTTPClient                  *http.Client
	Timeout                     time.Duration
	MaxResponseBytes            int64
	MaxTokenBytes, MaxCodeBytes int
}

// Format prevents credential disclosure, including through enclosing values.
func (DiscordConfig) Format(s fmt.State, _ rune) { redact(s) }

// MarshalJSON refuses implicit credential serialization.
func (DiscordConfig) MarshalJSON() ([]byte, error) { return nil, ErrDiscordConfiguration }

// MarshalText refuses implicit serialization, including map-key export.
func (DiscordConfig) MarshalText() ([]byte, error) { return nil, ErrDiscordConfiguration }

// NewDiscord constructs the existing native OAuth2 owner without IO. It fixes
// code/query/S256, client_secret_post, identify and the v10 current-user resource.
// The stable subject is the exact canonical positive uint64 decimal JSON string
// id, never a username, email or numeric coercion. Native callers bind the closed
// policy with ParseOAuth2QueryCallbackWithPolicy at the exact registered route;
// success and denial both require Discord's exact RFC9207 issuer. Positive token
// expiry does not extend the twenty-second original UserInfo evidence lifetime.
// This adds no OIDC, email/claim projection, signup, direct-token, refresh,
// revocation or HTTP/Reference operation. Close after admitted calls complete.
func NewDiscord(c DiscordConfig) (*oauth.OAuth2UserInfoProvider, error) {
	// Discord's metadata selects /api/oauth2/authorize; prose examples use the
	// alternate /oauth2/authorize. Pin metadata and v10, not an unversioned API.
	// See docs/discord-sources.md for the reviewed exact sources and digests.
	// #nosec G101 -- public provider endpoint URLs; the client secret comes from configuration.
	provider, err := oauth.NewOAuth2UserInfoProviderWithPolicy(oauth.OAuth2UserInfoConfig{
		ID: "discord", Version: c.Version, Issuer: "https://discord.com", ClientID: c.ClientID,
		AuthorizationEndpoint: "https://discord.com/api/oauth2/authorize", TokenEndpoint: "https://discord.com/api/oauth2/token",
		UserInfoEndpoint: "https://discord.com/api/v10/users/@me", RedirectURI: c.RedirectURI,
		ClientAuthentication: oauth.ClientSecretPost, ClientSecret: c.ClientSecret,
		Scopes: []string{"identify"}, SubjectClaim: "id", SubjectEncoding: oauth.OAuth2DiscordSnowflakeSubject,
		Clock: c.Clock, HTTPClient: c.HTTPClient, Timeout: c.Timeout, MaxResponseBytes: c.MaxResponseBytes, MaxTokenBytes: c.MaxTokenBytes, MaxCodeBytes: c.MaxCodeBytes,
	}, oauth.OAuth2DiscordOAuthAppPolicy)
	if err != nil {
		return nil, ErrDiscordConfiguration
	}
	return provider, nil
}
