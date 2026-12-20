//go:build integration

package reference_test

import (
	"context"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresOAuthProxyRemotePreviewSignin(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, oauthProxyPreview: true,
		oauthProxyPreviewConsumer: func(t *testing.T, ctx context.Context, p *referenceOAuthProxyPreviewProof, c reference.StoreConfiguration, features reference.FeatureSet, preview *httptest.Server, origin string, user identity.UserID) {
			p.remote = true
			p.prove(t, ctx, c, features, preview.Client(), preview.URL, origin, user)
		},
	}, true)
}
