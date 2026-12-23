//go:build integration

package postgres

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	clock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
)

// Reauthentication completes only through the query callback, so its
// constructor refuses a form_post provider.
func TestReauthenticationRefusesAFormPostProvider(t *testing.T) {
	f := reauthenticationNativeFixture(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	formPost, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: "generic", Version: 7, Issuer: "https://generic.example", AuthorizationEndpoint: "https://generic.example/authorize", TokenEndpoint: "https://generic.example/token", RedirectURI: oneTapStartOrigin + "/v1/oauth/callback/form-post", ResponseMode: "form_post", ClientID: "generic-client", ClientSecret: []byte("fixture-only-client-secret"), ClientAuthentication: oauth.ClientSecretPost, Scopes: []string{"openid"}, Algorithms: []string{"RS256"}, KeySet: &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, Clock: clock.System{}, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer formPost.Close()
	config := f.config
	config.Providers = []*oauth.OIDCProvider{formPost}
	_, err = NewReauthenticationService(f.pool, config)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) {
		t.Fatal("reauthentication accepted a form_post provider", err)
	}
	if _, err := NewReauthenticationService(f.pool, f.config); err != nil {
		t.Fatal("control: the query provider configuration was refused", err)
	}
}
