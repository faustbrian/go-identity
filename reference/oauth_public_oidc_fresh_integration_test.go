//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresManagedPublicOIDCFreshHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthPublicOIDCFresh: true})
}

func proveReferencePublicOIDCFreshHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	if fresh == nil {
		t.Fatal("public OIDC freshness requires genuine password sign-in")
	}

	for _, trial := range []referenceConfidentialOIDCTrial{
		{
			Label: "public-fresh-login", Redirect: referenceOIDCRedirect, Public: true,
			InitializeSigning: true, Prompt: "login",
		},
		{
			Label: "public-fresh-max-age-zero", Redirect: referenceOIDCRedirect, Public: true,
			Prompt: "consent", MaxAge: new(uint32(0)),
		},
		{
			Label: "public-login-consent", Redirect: referenceOIDCRedirect, Public: true,
			Prompt: "login consent",
		},
		{
			Label: "public-consent-login", Redirect: referenceOIDCRedirect, Public: true,
			Prompt: "consent login",
		},
	} {
		freshCalls := 0
		trial.FreshSession = func() ([]*http.Cookie, string) {
			freshCalls++
			if freshCalls != 1 {
				t.Fatalf("%s repeated genuine password sign-in", trial.Label)
			}
			return fresh()
		}
		proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF, trial)
		if freshCalls != 1 {
			t.Fatalf("%s did not require exactly one genuine password sign-in", trial.Label)
		}
	}
}
