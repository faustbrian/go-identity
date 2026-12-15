//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	rp "github.com/coreos/go-oidc/v3/oidc"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func TestReferencePostgresManagedPublicOIDCProfileHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthPublicOIDCProfile: true,
	})
}

func configureReferencePublicOIDCProfile(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferencePublicOIDC(t, c, origin)
	scopes, err := oauth.NewOIDCScopeCatalog([]string{"openid", "profile"})
	if err != nil {
		t.Fatal(err)
	}
	c.OAuthPublicOIDC.Protocol.OIDCScopes = scopes
	c.OAuthPublicOIDC.Protocol.ManagedClients.PublicOIDCScopes = scopes.Scopes()
}

func composeReferencePublicOIDCProfile(c reference.StoreConfiguration, deps reference.ReferenceDependencies) (reference.StoreSet, error) {
	schema := c.PasswordSignup.Native.FieldSchema
	return reference.ComposeStoresWithOAuthPublicOIDCProfile(c, deps, oauthpostgres.ProfileUserInfoConfig{
		AttributeSchemas: []identity.AttributeSchema{schema}, ProfileSchema: kernel.ProfileSchemaRef{ID: schema.ID, Version: schema.Version},
	})
}

// Registration, verification and password signin supply the real subject and
// original cookie. The retained TLS ceremony owns managed secretless client
// registration, explicit consent, S256 exchange and independently verified ID
// tokens. Display-name changes go through the existing native profile service.
func proveReferencePublicOIDCProfileHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, user identity.UserID) {
	t.Helper()
	var registered referenceConsentDeleteGrant
	var currentProfile identity.UserProfile
	profileSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF,
		referenceConfidentialOIDCTrial{
			Label: "public-profile", Redirect: referenceOIDCRedirect, InitializeSigning: true,
			Public: true, PublicProfile: true,
			SetDisplayName: func(name string) {
				currentProfile = updateReferenceOIDCDisplayName(t, ctx, c, deps, features, otpTenant, user, cookies, name)
			},
			KeepLiveGrant:        func(grant referenceConsentDeleteGrant) { registered = grant },
			ContinueAfterCapture: true,
		})
	if profileSubject == "" || registered.ClientID == "" || registered.ClientVersion == 0 || registered.ClientSecret != "" || registered.AccessToken == "" {
		t.Fatal("public profile trial did not retain the genuine secretless registration and verified subject")
	}
	if !time.Now().Before(registered.ValidUntil) {
		t.Fatal("original profile access lifetime elapsed before its withdrawal denial could be established")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/oauth2/userinfo", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+registered.AccessToken)
	transport := *client
	transport.Jar = nil
	response, err := transport.Do(request)
	if err != nil {
		t.Fatal("read public profile UserInfo after actual grant revocation", err)
	}
	wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
	closeErr := response.Body.Close()
	var denied map[string]json.RawMessage
	if readErr != nil || closeErr != nil || len(wire) > 4096 || response.StatusCode != http.StatusUnauthorized || json.Unmarshal(wire, &denied) != nil {
		t.Fatal("withdrawn public profile grant did not receive a bounded UserInfo denial", response.StatusCode, readErr, closeErr)
	}
	for _, claim := range []string{"sub", "name", "email", "email_verified"} {
		if _, present := denied[claim]; present {
			t.Fatal("withdrawn public profile grant disclosed an account claim", claim)
		}
	}

	if currentProfile.Name != "Changed Reference display name" {
		t.Fatal("openid-only trial must retain the actual nonempty current native display name")
	}
	openidSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF,
		referenceConfidentialOIDCTrial{
			Label: "public-profile-openid-only", Redirect: referenceOIDCRedirect,
			Public: true, PublicProfile: true, ExistingClient: &registered,
		})
	if openidSubject != profileSubject {
		t.Fatal("openid-only public consent changed the independently verified subject for the same client")
	}
}

func assertReferencePublicProfileOIDCMetadata(t *testing.T, provider *rp.Provider, origin string) {
	t.Helper()
	var metadata struct {
		oauth.DiscoveryOauthMetadata
		oauth.OIDCDiscoveryProjection
	}
	if err := provider.Claims(&metadata); err != nil {
		t.Fatal("decode independently discovered public profile issuer metadata", err)
	}
	if metadata.Issuer != origin || metadata.AuthorizationEndpoint != origin+"/oauth2/authorize" || metadata.TokenEndpoint != origin+"/oauth2/token" ||
		metadata.RevocationEndpoint != origin+"/oauth2/revoke" || metadata.UserInfoEndpoint != origin+"/oauth2/userinfo" || metadata.JWKSURI != origin+"/.well-known/jwks.json" {
		t.Fatal("public profile issuer metadata lost its exact HTTPS endpoints")
	}
	for _, methods := range [][]string{metadata.TokenEndpointAuthMethodsSupported, metadata.RevocationEndpointAuthMethodsSupported} {
		if !slices.Equal(methods, []string{"client_secret_basic", "none"}) {
			t.Fatal("public profile issuer metadata changed configured Basic and managed public none authentication")
		}
	}
	if !slices.Equal(metadata.GrantTypesSupported, []string{"authorization_code", "refresh_token"}) ||
		!slices.Equal(metadata.ResponseTypesSupported, []string{"code"}) || !slices.Equal(metadata.ResponseModesSupported, []string{"query"}) ||
		!slices.Equal(metadata.CodeChallengeMethodsSupported, []string{"S256"}) || !slices.Equal(metadata.ScopesSupported, []string{"identity:read", "openid", "profile"}) ||
		!slices.Equal(metadata.SubjectTypesSupported, []string{"public"}) || !slices.Equal(metadata.IDTokenSigningAlgValuesSupported, []string{"ES256"}) ||
		!slices.Equal(metadata.ClaimsSupported, []string{"iss", "sub", "aud", "azp", "iat", "exp", "nonce", "auth_time", "amr", "name"}) ||
		metadata.IntrospectionEndpoint != "" || metadata.EndSessionEndpoint != "" || len(metadata.IntrospectionEndpointAuthMethodsSupported) != 0 {
		t.Fatal("public profile issuer metadata exceeded the exact default-subject profile code/S256 selection")
	}
}
