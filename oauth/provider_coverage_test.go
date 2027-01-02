package oauth_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	oauth "github.com/faustbrian/go-identity/oauth"
)

// A nil or unconstructed OIDC provider reports no configuration and closes
// without effect; authorization parameters redact themselves.
func TestOIDCProviderZeroValuesAndParameterRedaction(t *testing.T) {
	var p *oauth.OIDCProvider
	if p.ID() != "" || p.Profile().ID != "" {
		t.Fatal("a nil provider reported configuration")
	}
	p.Close()
	if (&oauth.OIDCProvider{}).Profile().ID != "" {
		t.Fatal("an unconstructed provider reported a profile")
	}
	a := oauth.AuthorizationParameters{State: testNonce, Nonce: testNonce, PKCEChallenge: testNonce}
	if got := fmt.Sprintf("%v %+v", a, a); strings.Contains(got, testNonce) {
		t.Fatal("authorization parameters disclosed their values")
	}
}

// The Google Accounts constructor refuses a configuration the generic
// constructor refuses, after its own issuer check.
func TestGoogleAccountsProviderRefusesAnInvalidConfiguration(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := providerConfig(t, "https://accounts.google.com/token", nil, key)
	c.Issuer, c.AuthorizationEndpoint = "https://accounts.google.com", "https://accounts.google.com/authorize"
	c.Scopes = nil
	if p, err := oauth.NewGoogleAccountsProvider(c); err == nil || p != nil {
		t.Fatal("an invalid Google Accounts configuration was admitted")
	}
}

// oidcExchangeServer answers the token endpoint with one ID token.
func oidcExchangeServer(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-secret", "id_token": esToken(t, key, claims), "token_type": "Bearer", "expires_in": 3600})
	}))
	t.Cleanup(server.Close)
	return server
}

func oidcKind(err error) oauth.ErrorKind {
	var failure *oauth.Error
	if !errors.As(err, &failure) {
		return ""
	}
	return failure.Kind()
}

// Exchange refuses before any request when the code exceeds this provider's
// bound or the context ends before the callback custody is borrowed.
func TestOIDCProviderExchangeRefusesBeforeSending(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := oidcExchangeServer(t, key, oidcClaims(), &calls)
	t.Run("code over the bound", func(t *testing.T) {
		c := providerConfig(t, server.URL+"/token", server.Client(), key)
		c.MaxCodeBytes = 4
		p, err := oauth.NewOIDCProvider(c)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if _, err := p.Exchange(t.Context(), callback(t), verifier(t), testNonce); oidcKind(err) != oauth.InvalidInput || calls.Load() != 0 {
			t.Fatal("an oversized code was exchanged", err)
		}
	})
	t.Run("cancelled before custody", func(t *testing.T) {
		p, err := oauth.NewOIDCProvider(providerConfig(t, server.URL+"/token", server.Client(), key))
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		base, cancel := context.WithCancel(t.Context())
		defer cancel()
		if _, err := p.Exchange(oauth2CancelAtDeadline{Context: base, cancel: cancel}, callback(t), verifier(t), testNonce); oidcKind(err) != oauth.Unavailable || calls.Load() != 0 {
			t.Fatal("a cancellation before custody was not Unavailable", err)
		}
	})
}

// cancellingKeySet verifies with the real key, cancels the exchange's
// context on every call, and fails from call number failFrom on.
type cancellingKeySet struct {
	keys     *coreoidc.StaticKeySet
	cancel   context.CancelFunc
	calls    atomic.Int32
	failFrom int32
}

func (k *cancellingKeySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	n := k.calls.Add(1)
	k.cancel()
	if n >= k.failFrom {
		return nil, errors.New("controlled key outage")
	}
	return k.keys.VerifySignature(ctx, jwt)
}

// A verification failure while the exchange's context has ended is Unknown,
// not a refused proof: the code was already exchanged. That holds for the
// ID token and for its access-token binding.
func TestOIDCProviderCancelledVerificationIsUnknown(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		failFrom int32
		claims   func() map[string]any
	}{
		{"token verification", 1, oidcClaims},
		// The signature verifies; the access-token binding then fails with
		// the context already ended.
		{"access binding", 99, func() map[string]any { c := oidcClaims(); c["at_hash"] = "AAAAAAAAAAAAAAAAAAAAAA"; return c }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := oidcExchangeServer(t, key, tc.claims(), &calls)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			keys := &cancellingKeySet{keys: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, cancel: cancel, failFrom: tc.failFrom}
			c := providerConfig(t, server.URL+"/token", server.Client(), key)
			c.KeySet = keys
			p, err := oauth.NewOIDCProvider(c)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			out, err := p.Exchange(ctx, callback(t), verifier(t), testNonce)
			defer out.Tokens.Destroy()
			if oidcKind(err) != oauth.Unknown || out.Identity.Subject() != "" || calls.Load() != 1 || keys.calls.Load() != 1 {
				t.Fatal("a cancelled verification was not Unknown", err, keys.calls.Load())
			}
		})
	}
}

// oauth2FactsProvider is a Provider whose selected OAuth2 facts disagree
// with its base profile.
type oauth2FactsProvider struct {
	oauth.Provider
	facts oauth.OAuth2UserInfoProfile
}

func (p oauth2FactsProvider) OAuth2Profile() oauth.OAuth2UserInfoProfile { return p.facts }

// The registry refuses an empty or oversized set, an OAuth2 provider whose
// facts disagree with its profile, and two providers sharing a callback.
func TestProviderRegistryRefusesInconsistentSets(t *testing.T) {
	if _, err := oauth.NewProviderRegistry(); err == nil {
		t.Fatal("an empty registry was admitted")
	}
	gitlab, err := oauth.NewOAuth2UserInfoProvider(oauth2SecurityConfig("https://gitlab.example"))
	if err != nil {
		t.Fatal(err)
	}
	defer gitlab.Close()
	many := make([]oauth.Provider, 65)
	for i := range many {
		many[i] = gitlab
	}
	if _, err := oauth.NewProviderRegistry(many...); err == nil {
		t.Fatal("more than 64 providers were admitted")
	}
	facts := gitlab.OAuth2Profile()
	facts.Profile.RedirectURI = "https://application.example/other/callback"
	if _, err := oauth.NewProviderRegistry(oauth2FactsProvider{Provider: gitlab, facts: facts}); err == nil {
		t.Fatal("OAuth2 facts that disagree with the profile were admitted")
	}
	other := oauth2SecurityConfig("https://gitlab.example")
	other.ID = "gitlab-second"
	second, err := oauth.NewOAuth2UserInfoProvider(other)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, err := oauth.NewProviderRegistry(gitlab, second); err == nil {
		t.Fatal("two providers sharing one callback were admitted")
	}
	if registry, err := oauth.NewProviderRegistry(gitlab); err != nil {
		t.Fatal(err)
	} else if got, ok := registry.Lookup("gitlab"); !ok || got != oauth.Provider(gitlab) {
		t.Fatal("the registered provider was not returned")
	}
}
