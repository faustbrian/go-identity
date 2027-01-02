package oauth_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	oauth "github.com/faustbrian/go-identity/oauth"
)

// A direct signed assertion is refused for unusable input, a cancelled
// context, a closed provider, a verification that ends the context, a
// token carrying an exchange binding, and dates that do not project.
func TestVerifySignedAssertionRefusals(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newProvider := func(t *testing.T, keys coreoidc.KeySet) *oauth.OIDCProvider {
		t.Helper()
		c := providerConfig(t, "https://token.example/token", nil, key)
		if keys != nil {
			c.KeySet = keys
		}
		p, err := oauth.NewOIDCProvider(c)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}
	nonce := oauth.SignedAssertionNonce{OriginalNonce: testNonce}
	assertion := func(edit func(map[string]any)) oauth.SignedAssertion {
		claims := oidcClaims()
		if edit != nil {
			edit(claims)
		}
		return oauth.SignedAssertion{IDToken: []byte(esToken(t, key, claims))}
	}
	p := newProvider(t, nil)
	if _, err := p.VerifySignedAssertion(t.Context(), oauth.SignedAssertion{}, nonce); oidcKind(err) != oauth.InvalidInput {
		t.Fatal("an empty assertion was verified", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.VerifySignedAssertion(ctx, assertion(nil), nonce); oidcKind(err) != oauth.Unavailable {
		t.Fatal("a cancelled verification was not Unavailable", err)
	}
	for name, edit := range map[string]func(map[string]any){
		"access binding": func(c map[string]any) { c["at_hash"] = "AAAAAAAAAAAAAAAAAAAAAA" },
		"code binding":   func(c map[string]any) { c["c_hash"] = "AAAAAAAAAAAAAAAAAAAAAA" },
		"unprojectable":  func(c map[string]any) { c["exp"] = int64(253402300800) },
	} {
		if got, err := p.VerifySignedAssertion(t.Context(), assertion(edit), nonce); oidcKind(err) != oauth.InvalidProof || got.Subject() != "" {
			t.Fatal(name, "was not a refused proof", err)
		}
	}
	live, stop := context.WithCancel(t.Context())
	defer stop()
	cancelling := newProvider(t, &cancellingKeySet{keys: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, cancel: stop, failFrom: 99})
	if _, err := cancelling.VerifySignedAssertion(live, assertion(nil), nonce); oidcKind(err) != oauth.Unavailable {
		t.Fatal("a verification that ended the context was not Unavailable", err)
	}
	closed := newProvider(t, nil)
	closed.Close()
	if _, err := closed.VerifySignedAssertion(t.Context(), assertion(nil), nonce); oidcKind(err) != oauth.InvalidInput {
		t.Fatal("a closed provider verified an assertion", err)
	}
}

// A selected claim whose verified value the projection does not support
// refuses the whole assertion.
func TestVerifySignedAssertionRefusesAnUnsupportedSelectedClaim(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := oauth.NewOIDCProviderWithClaims(providerConfig(t, "https://token.example/token", nil, key), oauth.OIDCClaimProjectionConfig{Names: []string{"email"}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	claims := oidcClaims()
	claims["email"] = map[string]any{"nested": true}
	got, err := p.VerifySignedAssertion(t.Context(), oauth.SignedAssertion{IDToken: []byte(esToken(t, key, claims))}, oauth.SignedAssertionNonce{OriginalNonce: testNonce})
	if oidcKind(err) != oauth.InvalidProof || got.Subject() != "" {
		t.Fatal("an unsupported selected claim was projected", err)
	}
}
