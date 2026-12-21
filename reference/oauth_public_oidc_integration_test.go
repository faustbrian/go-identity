//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	rp "github.com/coreos/go-oidc/v3/oidc"
	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestReferencePostgresManagedPublicOIDCHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthPublicOIDC: true})
}

func configureReferencePublicOIDC(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferenceConfidentialOIDC(t, c, origin)
	issuer := reference.OAuthPublicOIDCConfiguration(*c.OAuthConfidentialOIDC)
	issuer.Protocol.ManagedClients.PublicClients = true
	issuer.Protocol.ManagedClients.PublicOIDC = true
	issuer.Protocol.ManagedClients.ConfidentialOIDC = false
	transport := reference.HTTPOAuthPublicOIDCConfiguration(*c.HTTPOAuthConfidentialOIDC)
	transport.Namespace = "reference-public-oidc-http"
	c.OAuthPublicOIDC, c.HTTPOAuthPublicOIDC = &issuer, &transport
	c.OAuthConfidentialOIDC, c.HTTPOAuthConfidentialOIDC = nil, nil
}

func proveReferencePublicOIDCHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF,
		referenceConfidentialOIDCTrial{Redirect: referenceOIDCRedirect, InitializeSigning: true, Public: true, BeforeAuthorization: func(clientID string) {
			challenge, err := oauth.S256Challenge(strings.Repeat("v", 43))
			if err != nil {
				t.Fatal(err)
			}
			query := url.Values{
				"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {referenceOIDCRedirect},
				"resource": {c.OAuthPublicOIDC.Protocol.Resource}, "scope": {"openid"}, "state": {"public-no-silent-selection"},
				"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "prompt": {"none"},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/oauth2/authorize?"+query.Encode(), nil)
			if err != nil {
				t.Fatal(err)
			}
			noRedirect := *client
			noRedirect.Jar = nil
			noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			response, err := noRedirect.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusBadRequest || response.Header.Get("Location") != "" {
				t.Fatal("consent-only public issuer accepted an unselected silent authorization", response.StatusCode)
			}
		}})
}

func assertReferencePublicOIDCMetadata(t *testing.T, provider *rp.Provider, origin string) {
	t.Helper()
	assertReferencePublicOIDCMetadataWithSubjects(t, provider, origin, []string{"public"})
}

func assertReferencePublicOIDCMetadataWithSubjects(t *testing.T, provider *rp.Provider, origin string, subjects []string) {
	t.Helper()
	var metadata struct {
		oauth.DiscoveryOauthMetadata
		oauth.OIDCDiscoveryProjection
	}
	if err := provider.Claims(&metadata); err != nil {
		t.Fatal("decode independently discovered public issuer metadata", err)
	}
	if metadata.Issuer != origin || metadata.AuthorizationEndpoint != origin+"/oauth2/authorize" || metadata.TokenEndpoint != origin+"/oauth2/token" ||
		metadata.RevocationEndpoint != origin+"/oauth2/revoke" || metadata.UserInfoEndpoint != origin+"/oauth2/userinfo" || metadata.JWKSURI != origin+"/.well-known/jwks.json" {
		t.Fatal("public issuer metadata did not retain its exact HTTPS endpoints")
	}
	for _, methods := range [][]string{metadata.TokenEndpointAuthMethodsSupported, metadata.RevocationEndpointAuthMethodsSupported} {
		if !slices.Equal(methods, []string{"client_secret_basic", "none"}) {
			t.Fatal("mixed issuer metadata did not advertise exactly configured Basic and managed public none")
		}
	}
	if !slices.Equal(metadata.GrantTypesSupported, []string{"authorization_code", "refresh_token"}) ||
		!slices.Equal(metadata.ResponseTypesSupported, []string{"code"}) || !slices.Equal(metadata.ResponseModesSupported, []string{"query"}) ||
		!slices.Equal(metadata.CodeChallengeMethodsSupported, []string{"S256"}) || !slices.Equal(metadata.ScopesSupported, []string{"identity:read", "openid"}) ||
		!slices.Equal(metadata.SubjectTypesSupported, subjects) || !slices.Equal(metadata.IDTokenSigningAlgValuesSupported, []string{"ES256"}) ||
		!slices.Equal(metadata.ClaimsSupported, []string{"iss", "sub", "aud", "azp", "iat", "exp", "nonce", "auth_time", "amr"}) ||
		metadata.IntrospectionEndpoint != "" || metadata.EndSessionEndpoint != "" || len(metadata.IntrospectionEndpointAuthMethodsSupported) != 0 {
		t.Fatal("public issuer metadata exceeded the selected code/S256, refresh and default-subject profile")
	}
}
