//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"slices"
	"testing"

	rp "github.com/coreos/go-oidc/v3/oidc"
	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestReferencePostgresManagedPublicOIDCEmailHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthPublicOIDCEmail: true,
	})
}

func configureReferencePublicOIDCEmail(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferencePublicOIDC(t, c, origin)
	scopes, err := oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
	if err != nil {
		t.Fatal(err)
	}
	c.OAuthPublicOIDC.Protocol.OIDCScopes = scopes
	c.OAuthPublicOIDC.Protocol.ManagedClients.PublicOIDCScopes = scopes.Scopes()
}

func proveReferencePublicOIDCEmailHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	var registered referenceConsentDeleteGrant
	emailSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF,
		referenceConfidentialOIDCTrial{
			Label: "public-email", Redirect: referenceOIDCRedirect, InitializeSigning: true,
			Public: true, PublicEmail: true, EmailUserInfo: true,
			KeepLiveGrant:        func(grant referenceConsentDeleteGrant) { registered = grant },
			ContinueAfterCapture: true,
		})
	if registered.ClientID == "" || registered.ClientVersion == 0 || registered.ClientSecret != "" {
		t.Fatal("public email trial did not retain the genuine secretless registration")
	}
	openidSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF,
		referenceConfidentialOIDCTrial{
			Label: "public-email-openid-only", Redirect: referenceOIDCRedirect,
			Public: true, PublicEmail: true, ExistingClient: &registered,
		})
	if openidSubject != emailSubject {
		t.Fatal("narrower public email consent changed the independently verified subject for the same client")
	}
	for _, path := range []string{"/oauth2/introspect", "/oauth2/end-session", "/v1/oauth-server/consent-list"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal("read unselected public email issuer route", err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatal("public email selection exposed an unselected issuer route", path, response.StatusCode)
		}
	}
}

func assertReferencePublicEmailOIDCMetadata(t *testing.T, provider *rp.Provider, origin string) {
	t.Helper()
	var metadata struct {
		oauth.DiscoveryOauthMetadata
		oauth.OIDCDiscoveryProjection
	}
	if err := provider.Claims(&metadata); err != nil {
		t.Fatal("decode independently discovered public email issuer metadata", err)
	}
	if metadata.Issuer != origin || metadata.AuthorizationEndpoint != origin+"/oauth2/authorize" || metadata.TokenEndpoint != origin+"/oauth2/token" ||
		metadata.RevocationEndpoint != origin+"/oauth2/revoke" || metadata.UserInfoEndpoint != origin+"/oauth2/userinfo" || metadata.JWKSURI != origin+"/.well-known/jwks.json" {
		t.Fatal("public email issuer metadata lost its exact HTTPS endpoints")
	}
	for _, methods := range [][]string{metadata.TokenEndpointAuthMethodsSupported, metadata.RevocationEndpointAuthMethodsSupported} {
		if !slices.Equal(methods, []string{"client_secret_basic", "none"}) {
			t.Fatal("public email issuer metadata changed configured Basic and managed public none authentication")
		}
	}
	if !slices.Equal(metadata.GrantTypesSupported, []string{"authorization_code", "refresh_token"}) ||
		!slices.Equal(metadata.ResponseTypesSupported, []string{"code"}) || !slices.Equal(metadata.ResponseModesSupported, []string{"query"}) ||
		!slices.Equal(metadata.CodeChallengeMethodsSupported, []string{"S256"}) || !slices.Equal(metadata.ScopesSupported, []string{"email", "identity:read", "openid"}) ||
		!slices.Equal(metadata.SubjectTypesSupported, []string{"public"}) || !slices.Equal(metadata.IDTokenSigningAlgValuesSupported, []string{"ES256"}) ||
		!slices.Equal(metadata.ClaimsSupported, []string{"iss", "sub", "aud", "azp", "iat", "exp", "nonce", "auth_time", "amr", "email", "email_verified"}) ||
		metadata.IntrospectionEndpoint != "" || metadata.EndSessionEndpoint != "" || len(metadata.IntrospectionEndpointAuthMethodsSupported) != 0 {
		t.Fatal("public email issuer metadata exceeded the exact default-subject email code/S256 profile")
	}
}
