//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresOAuthServerDiscoveryHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name   string
		public bool
	}{{name: "managed_basic"}, {name: "managed_public", public: true}} {
		t.Run(profile.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, oauthServerDiscovery: true, oauthPublicOIDC: profile.public,
			})
		})
	}
}

// proveReferenceOAuthServerDiscovery reads RFC 8414 metadata over the real
// HTTPS listener and checks it against the issuer's independently served OIDC
// discovery document and the mounted protocol routes.
func proveReferenceOAuthServerDiscovery(t *testing.T, ctx context.Context, c reference.StoreConfiguration, client *http.Client, origin string) {
	t.Helper()
	read := func(path string, into any) *http.Response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		if err != nil {
			t.Fatal("construct discovery request")
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("discovery HTTPS request failed", path)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<16))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || response.TLS == nil || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" || json.Unmarshal(body, into) != nil {
			t.Fatal("discovery document unavailable over HTTPS", path, response.StatusCode)
		}
		return response
	}
	var oauthDoc struct {
		Issuer                            string   `json:"issuer"`
		AuthorizationEndpoint             string   `json:"authorization_endpoint"`
		TokenEndpoint                     string   `json:"token_endpoint"`
		RevocationEndpoint                string   `json:"revocation_endpoint"`
		IntrospectionEndpoint             string   `json:"introspection_endpoint"`
		ScopesSupported                   []string `json:"scopes_supported"`
		GrantTypesSupported               []string `json:"grant_types_supported"`
		TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
		CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
		ProtectedResources                []string `json:"protected_resources"`
	}
	read("/.well-known/oauth-authorization-server", &oauthDoc)
	var oidcDoc struct {
		Issuer                            string   `json:"issuer"`
		AuthorizationEndpoint             string   `json:"authorization_endpoint"`
		TokenEndpoint                     string   `json:"token_endpoint"`
		RevocationEndpoint                string   `json:"revocation_endpoint"`
		ScopesSupported                   []string `json:"scopes_supported"`
		TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	}
	read("/.well-known/openid-configuration", &oidcDoc)
	methods := []string{"client_secret_basic"}
	if c.OAuthPublicOIDC != nil {
		methods = append(methods, "none")
	}
	if oauthDoc.Issuer != origin || oauthDoc.AuthorizationEndpoint != origin+"/oauth2/authorize" || oauthDoc.TokenEndpoint != origin+"/oauth2/token" ||
		oauthDoc.RevocationEndpoint != origin+"/oauth2/revoke" || oauthDoc.IntrospectionEndpoint != "" || !slices.Equal(oauthDoc.TokenEndpointAuthMethodsSupported, methods) ||
		!slices.Equal(oauthDoc.CodeChallengeMethodsSupported, []string{"S256"}) || !slices.Contains(oauthDoc.GrantTypesSupported, "authorization_code") ||
		!slices.Contains(oauthDoc.GrantTypesSupported, "refresh_token") || !slices.Contains(oauthDoc.ScopesSupported, "openid") || len(oauthDoc.ProtectedResources) != 1 {
		t.Fatal("OAuth metadata does not describe the mounted issuer routes", oauthDoc)
	}
	if oidcDoc.Issuer != oauthDoc.Issuer || oidcDoc.AuthorizationEndpoint != oauthDoc.AuthorizationEndpoint || oidcDoc.TokenEndpoint != oauthDoc.TokenEndpoint ||
		oidcDoc.RevocationEndpoint != oauthDoc.RevocationEndpoint || !slices.Equal(oidcDoc.ScopesSupported, oauthDoc.ScopesSupported) ||
		!slices.Equal(oidcDoc.TokenEndpointAuthMethodsSupported, oauthDoc.TokenEndpointAuthMethodsSupported) {
		t.Fatal("OAuth and OIDC discovery disagree for the same issuer")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/.well-known/oauth-authorization-server", nil)
	if err != nil {
		t.Fatal("construct discovery method request")
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("discovery method HTTPS request failed")
	}
	if closeErr := response.Body.Close(); closeErr != nil || response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal("discovery accepted a non-GET request", response.StatusCode)
	}
}
