package oauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
)

func TestSignedAssertionUsesStrictGenericIssuerWithoutExchange(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	client := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("unexpected exchange")
	}}}
	provider, err := oauth.NewOIDCProvider(providerConfig(t, "https://token.example/token", client, key))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	for _, scenario := range []struct {
		name  string
		alter func(map[string]any)
	}{
		{name: "exact"},
		{name: "issuer", alter: func(c map[string]any) { c["iss"] = "https://foreign.example" }},
		{name: "audience", alter: func(c map[string]any) { c["aud"] = "foreign-client" }},
		{name: "nonce", alter: func(c map[string]any) { c["nonce"] = strings.Repeat("B", 43) }},
		{name: "expired", alter: func(c map[string]any) { c["exp"] = testNow.Add(-2 * time.Minute).Unix() }},
		{name: "unbound-companion", alter: func(c map[string]any) { c["at_hash"] = nil }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			claims := oidcClaims()
			if scenario.alter != nil {
				scenario.alter(claims)
			}
			got, err := provider.VerifySignedAssertion(context.Background(), oauth.SignedAssertion{IDToken: []byte(esToken(t, key, claims))}, oauth.SignedAssertionNonce{OriginalNonce: testNonce})
			if scenario.alter != nil {
				assertGoogleCredentialFailure(t, got, err, oauth.InvalidProof)
			} else if err != nil || got.ProviderID() != provider.ID() || got.Subject() != claims["sub"] || got.Issuer() != claims["iss"] {
				t.Fatal("generic signed assertion did not preserve strict verified evidence", err)
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("direct signed assertion contacted an exchange endpoint")
	}
}
