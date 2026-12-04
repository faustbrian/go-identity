//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresManagedConfidentialOIDCEmailHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCEmail: true,
	})
}

func proveReferenceConfidentialOIDCEmailHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF,
		referenceConfidentialOIDCTrial{
			Label: "email", Redirect: referenceOIDCRedirect, InitializeSigning: true, EmailUserInfo: true,
		})
}
