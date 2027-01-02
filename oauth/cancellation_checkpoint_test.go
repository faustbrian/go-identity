package oauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-identity/oauth"
)

// cancelAt returns a context that is cancelled exactly when the named
// checkpoint runs, and counts how often that site was reached.
func cancelAt(t *testing.T, site string) (context.Context, *atomic.Int32) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	reached := new(atomic.Int32)
	t.Cleanup(oauth.SetCancellationCheckpointForTest(func(_ context.Context, at string) {
		if at == site {
			reached.Add(1)
			cancel()
		}
	}))
	return ctx, reached
}

func requireCheckpointKind(t *testing.T, err error, reached *atomic.Int32, kind oauth.ErrorKind) {
	t.Helper()
	if reached.Load() != 1 || oidcKind(err) != kind {
		t.Fatal("the checkpoint did not pin its outcome", reached.Load(), err)
	}
}

// A cancellation just before a send is the not-sent outcome: Unavailable,
// with nothing sent.
func TestCancellationBeforeSendIsUnavailable(t *testing.T) {
	t.Run("oauth2 userinfo", func(t *testing.T) {
		f := newOAuth2ExchangeFixture(t, oauth2TokenThenUser(oauth2ValidToken, `{"id":42}`), nil)
		ctx, reached := cancelAt(t, "oauth2-userinfo-send")
		_, err := f.exchange(t, ctx)
		requireCheckpointKind(t, err, reached, oauth.Unavailable)
		if f.calls.Load() != 0 {
			t.Fatal("a cancelled exchange was sent")
		}
	})
	t.Run("oidc", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		server := oidcExchangeServer(t, key, oidcClaims(), &calls)
		p, err := oauth.NewOIDCProvider(providerConfig(t, server.URL+"/token", server.Client(), key))
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		ctx, reached := cancelAt(t, "oidc-send")
		_, err = p.Exchange(ctx, callback(t), verifier(t), testNonce)
		requireCheckpointKind(t, err, reached, oauth.Unavailable)
		if calls.Load() != 0 {
			t.Fatal("a cancelled exchange was sent")
		}
	})
	t.Run("refresh", func(t *testing.T) {
		p, adapter, calls := refreshCoverageFixture(t, refreshTokenResponse, nil)
		ctx, reached := cancelAt(t, "refresh-send")
		_, err := adapter.Refresh(ctx, storedRefresh(t, p))
		requireCheckpointKind(t, err, reached, oauth.Unavailable)
		if calls.Load() != 0 {
			t.Fatal("a cancelled refresh was sent")
		}
	})
	t.Run("revoke", func(t *testing.T) {
		p, _, calls := refreshCoverageFixture(t, refreshTokenResponse, nil)
		revoker, err := oauth.NewOAuth2RefreshRevocationProvider(p, p.Profile().Issuer+"/revoke")
		if err != nil {
			t.Fatal(err)
		}
		ctx, reached := cancelAt(t, "revoke-send")
		requireCheckpointKind(t, revoker.Revoke(ctx, storedRefresh(t, p)), reached, oauth.Unavailable)
		if calls.Load() != 0 {
			t.Fatal("a cancelled revocation was sent")
		}
	})
}

// A cancellation before the proxy exchange's disposal revocation leaves the
// returned refresh token undisposed: Unknown, with the revocation unsent.
func TestCancellationBeforeProxyRevocationIsUnknown(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var tokens, revocations atomic.Int32
	var issuer string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/revoke" {
			revocations.Add(1)
			return
		}
		tokens.Add(1)
		claims := oidcClaims()
		claims["iss"] = issuer
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-secret", "refresh_token": "refresh-secret", "id_token": esToken(t, key, claims), "token_type": "Bearer", "expires_in": 3600})
	}))
	defer server.Close()
	issuer = server.URL
	config := providerConfig(t, server.URL+"/token", server.Client(), key)
	config.Issuer, config.AuthorizationEndpoint = issuer, issuer+"/authorize"
	provider, err := oauth.NewOIDCProvider(config)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	proxy, err := oauth.NewOIDCProxyExchange(provider, issuer+"/revoke")
	if err != nil {
		t.Fatal(err)
	}
	ctx, reached := cancelAt(t, "proxy-revoke-send")
	got, err := proxy.Exchange(ctx, callback(t), verifier(t), testNonce)
	requireCheckpointKind(t, err, reached, oauth.Unknown)
	if got.Subject() != "" || tokens.Load() != 1 || revocations.Load() != 0 {
		t.Fatal("the undisposed refresh returned an identity or the revocation was sent")
	}
}

// A cancellation after the shared callback's state was borrowed, a query
// callback parse, an Apple verification and a completed reauthentication
// exchange each ends with the outcome its check guarantees.
func TestCancellationAtLocalCheckpoints(t *testing.T) {
	t.Run("shared state borrow", func(t *testing.T) {
		var calls atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
		defer server.Close()
		shared, err := oauth.NewSharedOAuth2UserInfoProvider(sharedOAuth2UserInfoConfig(server, oauth2Clock{testNow}), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer shared.Close()
		pkce := sharedOAuth2UserInfoVerifier(t)
		original := sharedOAuth2UserInfoParameters(pkce)
		cb := sharedOAuth2UserInfoCallback(t, shared.Profile(), original.State)
		ctx, reached := cancelAt(t, "shared-state-borrow")
		_, err = shared.Exchange(ctx, cb, pkce, original)
		requireCheckpointKind(t, err, reached, oauth.Unavailable)
		if calls.Load() != 0 {
			t.Fatal("a cancelled shared exchange was sent")
		}
	})
	t.Run("callback parse", func(t *testing.T) {
		ctx, reached := cancelAt(t, "callback-parse")
		raw := url.Values{"code": {"code"}, "state": {testNonce}, "iss": {"https://issuer.example"}}.Encode()
		parsed, err := oauth.ParseQueryCallback(ctx, raw, queryProfile())
		if err == nil {
			parsed.Destroy()
		}
		requireCheckpointKind(t, err, reached, oauth.Unavailable)
	})
	t.Run("apple verified", func(t *testing.T) {
		key := appleCredentialKey(t)
		v, err := oauth.NewAppleCredentialVerifier(appleCredentialConfig(key))
		if err != nil {
			t.Fatal(err)
		}
		ctx, reached := cancelAt(t, "apple-verified")
		got, err := v.Verify(ctx, oauth.AppleCredential{IDToken: appleCredentialToken(t, key, appleCredentialClaims())}, oauth.AppleCredentialNonce{OriginalNonce: testNonce})
		requireCheckpointKind(t, err, reached, oauth.Unavailable)
		if got.Subject() != "" {
			t.Fatal("a cancelled verification returned an identity")
		}
	})
	t.Run("reauthentication exchanged", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		claims := oidcClaims()
		claims["auth_time"] = testNow.Unix()
		var calls atomic.Int32
		server := oidcExchangeServer(t, key, claims, &calls)
		p, err := oauth.NewOIDCProvider(providerConfig(t, server.URL+"/token", server.Client(), key))
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		ctx, reached := cancelAt(t, "reauthentication-exchanged")
		got, err := p.ReauthenticationExchange(ctx, callback(t), verifier(t), testNonce, testNow.Add(-time.Second), testNow.Add(time.Minute))
		requireCheckpointKind(t, err, reached, oauth.Unknown)
		if got.Subject() != "" || calls.Load() != 1 {
			t.Fatal("a cancelled reauthentication returned an identity or was not exchanged once")
		}
	})
}

// The form_post token verification borrows the code and then the token;
// a cancellation before either borrow is Unknown, and custody destroyed
// concurrently before either borrow is refused input.
func TestFormPostVerificationBorrowCheckpoints(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := formPostProvider(t, key)
	body := formPostBody(url.Values{"code": {formPostCode}, "id_token": {esToken(t, key, formPostClaims())}})
	for _, site := range []string{"form-post-code-borrow", "form-post-token-borrow"} {
		t.Run(site+" cancelled", func(t *testing.T) {
			ctx, reached := cancelAt(t, site)
			_, err := p.VerifyFormPostIDToken(ctx, parseFormPost(t, p.Profile(), body), testNonce, testNow.Add(-30*time.Second))
			requireCheckpointKind(t, err, reached, oauth.Unknown)
		})
		t.Run(site+" destroyed", func(t *testing.T) {
			cb := parseFormPost(t, p.Profile(), body)
			reached := new(atomic.Int32)
			t.Cleanup(oauth.SetCancellationCheckpointForTest(func(_ context.Context, at string) {
				if at == site {
					reached.Add(1)
					cb.Destroy()
				}
			}))
			_, err := p.VerifyFormPostIDToken(t.Context(), cb, testNonce, testNow.Add(-30*time.Second))
			requireCheckpointKind(t, err, reached, oauth.InvalidInput)
		})
	}
}
