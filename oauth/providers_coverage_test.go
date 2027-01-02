package oauth_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	oauth "github.com/faustbrian/go-identity/oauth"
)

// The proxy exchange refuses a nil adapter, a closed provider, and a
// revocation endpoint the pinned TLS peer name does not cover; an
// oversized revocation refusal stays Unknown.
func TestOIDCProxyExchangeBoundaries(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var nilExchange *oauth.OIDCProxyExchange
	if nilExchange.Profile().ID != "" {
		t.Fatal("a nil proxy exchange reported a profile")
	}
	if _, err := nilExchange.Exchange(t.Context(), callback(t), verifier(t), testNonce); oidcKind(err) != oauth.InvalidInput {
		t.Fatal("a nil proxy exchange exchanged", err)
	}
	var issuer string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/revoke" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
			return
		}
		claims := oidcClaims()
		claims["iss"] = issuer
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-secret", "refresh_token": "refresh-secret", "id_token": esToken(t, key, claims), "token_type": "Bearer", "expires_in": 3600})
	}))
	defer server.Close()
	issuer = server.URL
	config := providerConfig(t, server.URL+"/token", server.Client(), key)
	config.Issuer, config.AuthorizationEndpoint, config.MaxResponseBytes = issuer, issuer+"/authorize", 1024
	provider, err := oauth.NewOIDCProvider(config)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	exchange, err := oauth.NewOIDCProxyExchange(provider, issuer+"/revoke")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := exchange.Exchange(t.Context(), callback(t), verifier(t), testNonce); oidcKind(err) != oauth.Unknown || got.Subject() != "" {
		t.Fatal("an oversized revocation refusal was not Unknown", err)
	}
	pinned := providerConfig(t, "https://token.example/token", nil, key)
	pinned.HTTPClient = &http.Client{Transport: server.Client().Transport.(*http.Transport).Clone()}
	pinned.HTTPClient.Transport.(*http.Transport).TLSClientConfig.ServerName = "token.example"
	pinnedProvider, err := oauth.NewOIDCProvider(pinned)
	if err != nil {
		t.Fatal(err)
	}
	defer pinnedProvider.Close()
	if _, err := oauth.NewOIDCProxyExchange(pinnedProvider, "https://issuer.example/revoke"); err == nil {
		t.Fatal("a revocation endpoint outside the pinned TLS peer was admitted")
	}
	pinnedProvider.Close()
	if _, err := oauth.NewOIDCProxyExchange(provider, ""); err != nil {
		t.Fatal(err)
	}
	provider.Close()
	if _, err := oauth.NewOIDCProxyExchange(provider, ""); err == nil {
		t.Fatal("a closed provider was adapted")
	}
}

// A nil shared provider refuses every operation, and a cancelled context is
// Unavailable before custody.
func TestSharedOAuth2UserInfoProviderBoundaries(t *testing.T) {
	var p *oauth.SharedOAuth2UserInfoProvider
	if p.Profile().ID != "" {
		t.Fatal("a nil shared provider reported a profile")
	}
	if _, err := p.Authorization(t.Context(), oauth.AuthorizationParameters{}); oidcKind(err) != oauth.InvalidInput {
		t.Fatal("a nil shared provider authorized", err)
	}
	if _, err := p.Exchange(t.Context(), oauth.QueryCallback{}, oauth.PKCEVerifier{}, oauth.AuthorizationParameters{}); oidcKind(err) != oauth.InvalidInput {
		t.Fatal("a nil shared provider exchanged", err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	shared, err := oauth.NewSharedOAuth2UserInfoProvider(sharedOAuth2UserInfoConfig(server, oauth2Clock{testNow}), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := shared.Exchange(ctx, oauth.QueryCallback{}, oauth.PKCEVerifier{}, oauth.AuthorizationParameters{}); oidcKind(err) != oauth.Unavailable {
		t.Fatal("a cancelled shared exchange was not Unavailable", err)
	}
}

// Apple credential verification fills in its documented defaults.
func TestAppleCredentialVerifierDefaults(t *testing.T) {
	c := appleCredentialConfig(appleCredentialKey(t))
	c.Clock, c.Timeout, c.ClockSkew = nil, 0, 0
	if v, err := oauth.NewAppleCredentialVerifier(c); err != nil || v == nil {
		t.Fatal("a configuration relying on defaults was refused", err)
	}
}

// Token credential verification refuses a nil provider, is Unknown when the
// context is already cancelled, and Unknown when verification ends it.
func TestVerifyTokenCredentialCancellationAndNil(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := tokenCredentialProvider(t, key, platformAudience)
	credential := oauth.TokenCredential{IDToken: []byte(esToken(t, key, platformClaims())), Audience: platformAudience}
	var nilProvider *oauth.OIDCProvider
	if _, err := nilProvider.VerifyTokenCredential(t.Context(), credential, testNonce, testNow.Add(-time.Minute)); oidcKind(err) != oauth.InvalidInput {
		t.Fatal("a nil provider verified a token credential", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.VerifyTokenCredential(ctx, credential, testNonce, testNow.Add(-time.Minute)); oidcKind(err) != oauth.Unknown {
		t.Fatal("a cancelled verification was not Unknown", err)
	}
	live, stop := context.WithCancel(t.Context())
	defer stop()
	c := providerConfig(t, "https://issuer.example/token", nil, key)
	c.PlatformAudiences = []string{platformAudience}
	c.KeySet = &cancellingKeySet{keys: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, cancel: stop, failFrom: 1}
	cancelling, err := oauth.NewOIDCProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelling.Close()
	if _, err := cancelling.VerifyTokenCredential(live, credential, testNonce, testNow.Add(-time.Minute)); oidcKind(err) != oauth.Unknown {
		t.Fatal("a verification that ended the context was not Unknown", err)
	}
}

// Reauthentication refuses a nil provider and a cancelled context before
// any request.
func TestReauthenticationBoundaries(t *testing.T) {
	var p *oauth.OIDCProvider
	if _, err := p.ReauthenticationAuthorization(t.Context(), oauth.AuthorizationParameters{}); oidcKind(err) != oauth.InvalidInput {
		t.Fatal("a nil provider authorized reauthentication", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := oauth.NewOIDCProvider(providerConfig(t, "https://issuer.example/token", nil, key))
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := provider.ReauthenticationExchange(ctx, callback(t), verifier(t), testNonce, testNow.Add(-time.Second), testNow.Add(time.Minute)); oidcKind(err) != oauth.Unavailable {
		t.Fatal("a cancelled reauthentication was not Unavailable", err)
	}
}
