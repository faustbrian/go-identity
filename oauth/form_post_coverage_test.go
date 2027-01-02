package oauth_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/url"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	oauth "github.com/faustbrian/go-identity/oauth"
)

// A nil provider refuses, a cancelled context is Unknown before the token
// is read, and a key-set verification that ends the context is Unknown
// rather than a refused proof.
func TestVerifyFormPostIDTokenBoundaryOutcomes(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := formPostProvider(t, key)
	body := formPostBody(url.Values{"code": {formPostCode}, "id_token": {esToken(t, key, formPostClaims())}})
	issuedAfter := testNow.Add(-30 * time.Second)
	var nilProvider *oauth.OIDCProvider
	if _, err := nilProvider.VerifyFormPostIDToken(t.Context(), parseFormPost(t, p.Profile(), body), testNonce, issuedAfter); oidcKind(err) != oauth.InvalidInput {
		t.Fatal("a nil provider verified a token", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.VerifyFormPostIDToken(ctx, parseFormPost(t, p.Profile(), body), testNonce, issuedAfter); oidcKind(err) != oauth.Unknown {
		t.Fatal("a cancelled verification was not Unknown", err)
	}
	live, stop := context.WithCancel(t.Context())
	defer stop()
	c := providerConfig(t, "https://issuer.example/token", nil, key)
	c.ResponseMode = "form_post"
	c.KeySet = &cancellingKeySet{keys: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, cancel: stop, failFrom: 1}
	cancelling, err := oauth.NewOIDCProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelling.Close()
	if _, err := cancelling.VerifyFormPostIDToken(live, parseFormPost(t, cancelling.Profile(), body), testNonce, issuedAfter); oidcKind(err) != oauth.Unknown {
		t.Fatal("a verification that ended the context was not Unknown", err)
	}
}
