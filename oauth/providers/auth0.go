package providers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
)

// ErrAuth0Configuration rejects invalid startup configuration without retaining
// metadata, credentials, tenant identifiers or collaborator diagnostics.
var ErrAuth0Configuration = errors.New("providers: invalid Auth0 configuration")

// Auth0Config selects one existing-account hosted-tenant browser profile.
// Domain is a canonical lowercase hosted *.auth0.com DNS hostname, not a URL;
// Issuer must equal https://Domain/ including the trailing slash. Custom domains
// are not selected. Metadata is the exact reviewed tenant discovery response,
// at most 64 KiB, and MetadataSHA256 is its separately configured nonzero pin.
// The deployment owner authenticates and reviews its origin: a digest alone
// proves byte identity, not provider authenticity. KeySet is an explicit trusted,
// concurrency-safe signer-key collaborator provisioned from the reviewed JWKS
// authority. No discovery, key retrieval or background refresh happens here.
// Version changes with trusted configuration, including keys. ClientSecret and
// Scopes are copied; clear the source secret after construction. Do not mutate
// inputs concurrently with construction. Clock/HTTPClient and resource limits
// retain GoogleConfig's ownership and defaults.
type Auth0Config struct {
	Version                               uint64
	Domain, Issuer, ClientID, RedirectURI string
	ClientSecret                          []byte
	Metadata                              []byte
	MetadataSHA256                        [sha256.Size]byte
	Scopes                                []string
	KeySet                                oauth.SigningKeySet
	Clock                                 oauth.Clock
	HTTPClient                            *http.Client
	Timeout, ClockSkew                    time.Duration
	MaxResponseBytes                      int64
	MaxTokenBytes, MaxCodeBytes           int
}

// Format redacts configuration even through enclosing or pointer diagnostics.
func (Auth0Config) Format(s fmt.State, _ rune) { redact(s) }

// MarshalJSON refuses implicit credential and metadata serialization.
func (Auth0Config) MarshalJSON() ([]byte, error) { return nil, ErrAuth0Configuration }

// MarshalText refuses implicit serialization, including map keys.
func (Auth0Config) MarshalText() ([]byte, error) { return nil, ErrAuth0Configuration }

// Auth0Provider seals the metadata-reviewed built-in profile for safe catalog
// projection. Its private existing OAuth owner performs all protocol operations;
// the seal adds no identity engine, account, state, session or retry authority.
// Use the returned pointer without copying it. Concurrent operations with
// distinct admitted callback/verifier custody follow oauth.OIDCProvider's
// contract. Nil/zero owners have no capability. Close after admitted calls finish.
type Auth0Provider struct {
	provider *oauth.OIDCProvider
}

var _ oauth.Provider = (*Auth0Provider)(nil)

// Format redacts the owner and its retained configuration.
func (Auth0Provider) Format(s fmt.State, _ rune) { redact(s) }

// MarshalJSON refuses implicit owner serialization.
func (Auth0Provider) MarshalJSON() ([]byte, error) { return nil, ErrAuth0Configuration }

// MarshalText refuses implicit owner serialization.
func (Auth0Provider) MarshalText() ([]byte, error) { return nil, ErrAuth0Configuration }

// ID returns the stable selected ID, or empty for a nil/zero owner.
func (p *Auth0Provider) ID() string { return p.oidc().ID() }

// Profile returns the existing defensive, secret-free configuration projection.
// Nil/zero owners return an empty profile; slices are independently copied.
func (p *Auth0Provider) Profile() oauth.ProviderProfile { return p.oidc().Profile() }

// Authorization delegates the existing bounded code/query/S256/nonce operation.
// Native state generation and authenticated transaction binding remain required.
func (p *Auth0Provider) Authorization(ctx context.Context, parameters oauth.AuthorizationParameters) (oauth.AuthorizationRequest, error) {
	return p.oidc().Authorization(ctx, parameters)
}

// Exchange delegates exactly one bounded token request and strict original
// ID-token verification. The native owner must first authenticate and reserve
// state, bind the exact parsed callback/profile and decrypt PKCE. The caller
// destroys returned token custody on every path. No retry or UserInfo occurs.
func (p *Auth0Provider) Exchange(ctx context.Context, input identity.OAuthCallbackInput, verifier oauth.PKCEVerifier, nonce string) (oauth.ExchangeResult, error) {
	return p.oidc().Exchange(ctx, input, verifier, nonce)
}

// Close idempotently clears the private copied secret and idle transport state.
// It does not cancel admitted requests or close caller-owned collaborators.
func (p *Auth0Provider) Close() { p.oidc().Close() }

func (p *Auth0Provider) oidc() *oauth.OIDCProvider {
	if p == nil {
		return nil
	}
	return p.provider
}

// NewAuth0 constructs a sealed hosted-tenant provider without external IO.
// Exact pinned metadata must advertise code/query, authorization_code, S256,
// RS256, public subjects, Basic client authentication and RFC9207 issuer
// responses. Nil Scopes selects openid,profile,email; a unique explicit subset
// must retain openid. Endpoints must match the reviewed same-tenant paths.
// This selects no signup, email auto-link/verification, native-token, UserInfo
// enrichment, refresh, revocation, remote logout, enterprise or HTTP operation.
// Failures return nil,ErrAuth0Configuration without underlying diagnostics.
func NewAuth0(c Auth0Config) (*Auth0Provider, error) {
	if !auth0HostedDomain(c.Domain) || c.Issuer != "https://"+c.Domain+"/" {
		return nil, ErrAuth0Configuration
	}
	if len(c.Metadata) == 0 || len(c.Metadata) > 64<<10 || c.MetadataSHA256 == ([sha256.Size]byte{}) || sha256.Sum256(c.Metadata) != c.MetadataSHA256 || !utf8.Valid(c.Metadata) {
		return nil, ErrAuth0Configuration
	}
	fields, err := keycloakMetadataFields(c.Metadata)
	if err != nil {
		return nil, ErrAuth0Configuration
	}
	// Auth0 issuer values retain the trailing slash. Treating it as an alias
	// would widen account identity; see docs/auth0-sources.md and RFC9207.
	issuer, valid := keycloakMetadataString(fields, "issuer")
	if !valid || issuer != c.Issuer {
		return nil, ErrAuth0Configuration
	}
	endpoints := make(map[string]string, 4)
	// #nosec G101 -- OpenID metadata field names and paths, not credentials.
	for name, path := range map[string]string{
		"authorization_endpoint": "authorize", "token_endpoint": "oauth/token",
		"userinfo_endpoint": "userinfo", "jwks_uri": ".well-known/jwks.json",
	} {
		endpoint, ok := keycloakMetadataString(fields, name)
		if !ok || endpoint != issuer+path {
			return nil, ErrAuth0Configuration
		}
		endpoints[name] = endpoint
	}
	for name, required := range map[string]string{
		"response_types_supported": "code", "response_modes_supported": "query",
		"grant_types_supported": "authorization_code", "subject_types_supported": "public",
		"id_token_signing_alg_values_supported": "RS256", "token_endpoint_auth_methods_supported": "client_secret_basic",
		"code_challenge_methods_supported": "S256",
	} {
		values, ok := keycloakMetadataStrings(fields, name)
		if !ok || !slices.Contains(values, required) {
			return nil, ErrAuth0Configuration
		}
	}
	// Auth0's tenant setting makes RFC9207 support conditional. An absent
	// advertisement cannot satisfy the existing exact-issuer callback parser.
	// Official tenant-setting reference and RFC9207: docs/auth0-sources.md.
	if !bytes.Equal(bytes.TrimSpace(fields["authorization_response_iss_parameter_supported"]), []byte("true")) {
		return nil, ErrAuth0Configuration
	}
	scopes := c.Scopes
	if scopes == nil {
		scopes = []string{"openid", "profile", "email"}
	}
	advertised, ok := keycloakMetadataStrings(fields, "scopes_supported")
	if !ok || len(scopes) < 1 || len(scopes) > 3 || !slices.Contains(scopes, "openid") {
		return nil, ErrAuth0Configuration
	}
	seen := make(map[string]bool, 3)
	for _, scope := range scopes {
		if scope != "openid" && scope != "profile" && scope != "email" || seen[scope] || !slices.Contains(advertised, scope) {
			return nil, ErrAuth0Configuration
		}
		seen[scope] = true
	}
	provider, err := oauth.NewOIDCProvider(oauth.OIDCConfig{
		ID: "auth0", Version: c.Version, Issuer: issuer,
		AuthorizationEndpoint: endpoints["authorization_endpoint"], TokenEndpoint: endpoints["token_endpoint"],
		ClientID: c.ClientID, ClientSecret: c.ClientSecret, ClientAuthentication: oauth.ClientSecretBasic,
		RedirectURI: c.RedirectURI, Scopes: scopes, Algorithms: []string{"RS256"},
		KeySet: c.KeySet, Clock: c.Clock, HTTPClient: c.HTTPClient, Timeout: c.Timeout, ClockSkew: c.ClockSkew,
		MaxResponseBytes: c.MaxResponseBytes, MaxTokenBytes: c.MaxTokenBytes, MaxCodeBytes: c.MaxCodeBytes,
	})
	if err != nil {
		return nil, ErrAuth0Configuration
	}
	return &Auth0Provider{provider: provider}, nil
}

// Restrict this finite profile to explicitly configured hosted Auth0 tenants.
// Custom-domain authority needs a separate reviewed pin; see docs/auth0.md.
func auth0HostedDomain(domain string) bool {
	if len(domain) > 253 || !strings.HasSuffix(domain, ".auth0.com") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			ch := label[i]
			if ch != '-' && (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') {
				return false
			}
		}
	}
	return true
}
