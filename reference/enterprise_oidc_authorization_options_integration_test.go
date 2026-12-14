//go:build integration

package reference_test

import (
	"net/url"
	"slices"
	"testing"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresEnterpriseOIDCAuthorizationOptions(t *testing.T) {
	proof := &referenceEnterpriseOIDCAuthorizationOptionsProof{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline:                   true,
		organization:                       true,
		enterpriseOIDC:                     true,
		enterpriseOIDCAuthorizationOptions: proof,
	})
	if !proof.observed {
		t.Fatal("configured OIDC options never reached the native browser redirect")
	}
}

type referenceEnterpriseOIDCAuthorizationOptionsProof struct {
	observed bool
}

func (p *referenceEnterpriseOIDCAuthorizationOptionsProof) configure(t *testing.T, c *reference.StoreConfiguration, provider *referenceEnterpriseIssuer) {
	t.Helper()
	if c.EnterpriseOIDC == nil || len(c.EnterpriseOIDC.Login.Profiles) != 1 || provider == nil {
		t.Fatal("authorization options require the original managed OIDC fixture")
	}
	options := oauth.OIDCAuthorizationOptions{
		Prompt:    "select_account",
		LoginHint: "reference-operator@example.invalid",
	}
	c.EnterpriseOIDC.Login.Profiles[0].AuthorizationOptions = options
	provider.checkAuthorizationURL = func(t *testing.T, authorizationURL string) {
		t.Helper()
		u, err := url.Parse(authorizationURL)
		if err != nil {
			t.Fatal("managed OIDC returned an invalid authorization URL")
		}
		query, err := url.ParseQuery(u.RawQuery)
		if err != nil || !slices.Equal(query["prompt"], []string{options.Prompt}) ||
			!slices.Equal(query["login_hint"], []string{options.LoginHint}) ||
			query.Get("client_id") != enterpriseProviderClient ||
			query.Get("code_challenge_method") != "S256" ||
			query.Get("state") == "" || query.Get("nonce") == "" {
			t.Fatal("configured options did not reach the original state-bound OIDC redirect")
		}
		p.observed = true
	}
}
