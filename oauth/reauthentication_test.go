package oauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	goidentity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-identity/oauth"
)

func TestOIDCReauthenticationAuthorizationAddsOnlyExactFreshness(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := oauth.NewOIDCProvider(providerConfig(t, "https://issuer.example/token", nil, key))
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	parameters := oidcAuthorizationParameters()
	ordinary, err := provider.Authorization(t.Context(), parameters)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := provider.ReauthenticationAuthorization(t.Context(), parameters)
	if err != nil {
		t.Fatal(err)
	}
	ordinaryURL, _ := url.Parse(ordinary.URL())
	freshURL, _ := url.Parse(fresh.URL())
	before, after := ordinaryURL.Query(), freshURL.Query()
	if values := after["max_age"]; len(values) != 1 || values[0] != "0" {
		t.Fatal("fresh authorization did not require exact max_age=0")
	}
	after.Del("max_age")
	if before.Has("max_age") || before.Has("prompt") || !reflect.DeepEqual(before, after) || freshURL.Scheme != ordinaryURL.Scheme || freshURL.Host != ordinaryURL.Host || freshURL.Path != ordinaryURL.Path {
		t.Fatal("fresh authorization rewired original code/query/nonce/state/S256 profile")
	}
	unchanged, err := provider.Authorization(t.Context(), parameters)
	if err != nil || unchanged.URL() != ordinary.URL() {
		t.Fatal("opt-in freshness changed ordinary authorization")
	}
	provider.Close()
	if request, err := provider.ReauthenticationAuthorization(t.Context(), parameters); err == nil || request.URL() != "" {
		t.Fatal("closed provider issued fresh authorization")
	}
}

func TestOIDCReauthenticationExchangeRequiresOriginalSignedFreshness(t *testing.T) {
	for _, test := range []struct {
		name                               string
		authTime                           any
		start, now, signedExpiry, deadline time.Time
		accepted                           bool
	}{
		{"fresh", testNow.Unix(), testNow.Add(-time.Second), testNow, testNow.Add(time.Minute), testNow.Add(30 * time.Second), true},
		{"missing auth_time", nil, testNow.Add(-time.Second), testNow, testNow.Add(time.Minute), testNow.Add(30 * time.Second), false},
		// The start is database time, so auth_time may precede it by up to
		// goidentity.MaximumStampLead; one second further is refused.
		{"before original start within the lead", testNow.Add(-2 * time.Second).Unix(), testNow.Add(-time.Second), testNow, testNow.Add(time.Minute), testNow.Add(30 * time.Second), true},
		{"before original start just past the lead", testNow.Add(-goidentity.MaximumStampLead - 2*time.Second).Unix(), testNow.Add(-time.Second), testNow, testNow.Add(time.Minute), testNow.Add(30 * time.Second), false},
		{"database start leads this clock by 2s", testNow.Add(-time.Second).Unix(), testNow.Add(2 * time.Second), testNow, testNow.Add(time.Minute), testNow.Add(30 * time.Second), true},
		{"future auth_time", testNow.Add(time.Second).Unix(), testNow.Add(-time.Second), testNow, testNow.Add(time.Minute), testNow.Add(30 * time.Second), false},
		{"same second before subsecond start", testNow.Unix(), testNow.Add(250 * time.Millisecond), testNow.Add(900 * time.Millisecond), testNow.Add(time.Minute), testNow.Add(30 * time.Second), true},
		{"next provider second", testNow.Add(time.Second).Unix(), testNow.Add(250 * time.Millisecond), testNow.Add(2 * time.Second), testNow.Add(time.Minute), testNow.Add(30 * time.Second), true},
		{"signed proof expiry caps evidence", testNow.Unix(), testNow.Add(-time.Second), testNow, testNow.Add(10 * time.Second), testNow.Add(30 * time.Second), true},
		{"expired signed proof inside ordinary skew", testNow.Add(-2 * time.Second).Unix(), testNow.Add(-3 * time.Second), testNow, testNow.Add(-time.Second), testNow.Add(30 * time.Second), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				wire, err := io.ReadAll(r.Body)
				values, parseErr := url.ParseQuery(string(wire))
				if err != nil || parseErr != nil || r.Method != http.MethodPost || r.URL.Path != "/token" || len(values) != 4 || values.Get("code") != " exact +/=: code " || values.Get("code_verifier") != testVerifier || values.Get("grant_type") != "authorization_code" || values.Get("redirect_uri") != "https://application.example/callback" {
					t.Error("reauthentication did not use exact original one-code/PKCE exchange")
				}
				claims := oidcClaims()
				claims["iat"], claims["exp"] = test.now.Unix(), test.signedExpiry.Unix()
				if test.signedExpiry.Before(test.now) {
					claims["iat"] = test.now.Add(-10 * time.Second).Unix()
				}
				if test.authTime != nil {
					claims["auth_time"] = test.authTime
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "synthetic-access-secret", "refresh_token": "synthetic-refresh-secret", "id_token": esToken(t, key, claims), "token_type": "Bearer", "expires_in": 3600})
			}))
			t.Cleanup(server.Close)
			config := providerConfig(t, server.URL+"/token", server.Client(), key)
			config.Clock = fixedClock{test.now}
			provider, err := oauth.NewOIDCProvider(config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(provider.Close)
			identity, err := provider.ReauthenticationExchange(t.Context(), callback(t), verifier(t), testNonce, test.start, test.deadline)
			if calls.Load() != 1 {
				t.Fatal("freshness exchange retried or skipped the original code")
			}
			if !test.accepted {
				requireReauthenticationError(t, err, oauth.InvalidProof)
				if identity.Subject() != "" {
					t.Fatal("rejected signed freshness exposed provider identity")
				}
				return
			}
			if err != nil || identity.ProviderID() != "generic" || identity.Subject() != "provider-subject" || identity.Issuer() != "https://issuer.example" {
				t.Fatal("genuine signed fresh response did not return verified identity", err)
			}
			authTime, present := identity.AuthenticationTime()
			if !present || authTime.Add(goidentity.MaximumStampLead).Before(test.start) || authTime.After(test.now) || identity.IDTokenExpiresAt() != test.signedExpiry || identity.EvidenceExpiresAt() != minTimeForReauthenticationTest(test.signedExpiry, test.deadline) {
				t.Fatal("fresh identity changed signed times or original evidence deadline")
			}
			if strings.Contains(string(mustJSONReauthenticationIdentity(t, identity)), "synthetic-") {
				t.Fatal("evidence-only result exposed received tokens")
			}
		})
	}
}

func TestOIDCReauthenticationExpiredOriginalStopsBeforeProviderIO(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	provider, err := oauth.NewOIDCProvider(providerConfig(t, server.URL, server.Client(), key))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	for _, window := range [][2]time.Time{{{}, testNow.Add(time.Minute)}, {testNow, {}}, {testNow, testNow}, {testNow.Add(-time.Minute), testNow}, {testNow.Add(goidentity.MaximumStampLead + time.Second), testNow.Add(time.Minute)}} {
		identity, err := provider.ReauthenticationExchange(t.Context(), callback(t), verifier(t), testNonce, window[0], window[1])
		requireReauthenticationError(t, err, oauth.InvalidInput)
		if identity.Subject() != "" {
			t.Fatal("invalid original window exposed identity")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("stale original flow reached token endpoint")
	}
}

func TestOIDCReauthenticationPreservesRefusalAndUnknown(t *testing.T) {
	for _, test := range []struct {
		status int
		body   string
		kind   oauth.ErrorKind
	}{
		{400, `{"error":"invalid_grant","error_description":"synthetic-provider-private"}`, oauth.Refused},
		{503, `{"error":"server_error"}`, oauth.Unknown},
		{200, `{"`, oauth.Unknown},
	} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(test.status)
			io.WriteString(w, test.body)
		}))
		t.Cleanup(server.Close)
		provider, err := oauth.NewOIDCProvider(providerConfig(t, server.URL, server.Client(), key))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(provider.Close)
		identity, err := provider.ReauthenticationExchange(t.Context(), callback(t), verifier(t), testNonce, testNow.Add(-time.Second), testNow.Add(time.Minute))
		requireReauthenticationError(t, err, test.kind)
		if calls.Load() != 1 || identity.Subject() != "" || strings.Contains(err.Error(), "synthetic-provider-private") {
			t.Fatal("freshness path retried, leaked or replaced original provider disposition")
		}
	}
}

type reauthenticationTestClock struct{ nanos atomic.Int64 }

func (c *reauthenticationTestClock) Now() time.Time { return time.Unix(0, c.nanos.Load()).UTC() }

func TestOIDCReauthenticationWindowClosesAfterProviderResponse(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := &reauthenticationTestClock{}
	clock.nanos.Store(testNow.UnixNano())
	deadline := testNow.Add(2 * time.Second)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.Copy(io.Discard, r.Body)
		claims := oidcClaims()
		claims["auth_time"] = testNow.Unix()
		clock.nanos.Store(deadline.UnixNano())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "synthetic-access-secret", "refresh_token": "synthetic-refresh-secret", "id_token": esToken(t, key, claims), "token_type": "Bearer", "expires_in": 3600})
	}))
	t.Cleanup(server.Close)
	config := providerConfig(t, server.URL, server.Client(), key)
	config.Clock = clock
	provider, err := oauth.NewOIDCProvider(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	identity, err := provider.ReauthenticationExchange(t.Context(), callback(t), verifier(t), testNonce, testNow.Add(-time.Second), deadline)
	requireReauthenticationError(t, err, oauth.InvalidProof)
	if calls.Load() != 1 || identity.Subject() != "" {
		t.Fatal("closed original window was renewed or treated as an unattempted exchange")
	}
}

func TestOIDCReauthenticationOriginalAndCallerDeadlinesBoundActiveExchange(t *testing.T) {
	for _, earlierCaller := range []bool{false, true} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); <-r.Context().Done() }))
		t.Cleanup(server.Close)
		provider, err := oauth.NewOIDCProvider(providerConfig(t, server.URL, server.Client(), key))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(provider.Close)
		ctx := t.Context()
		var cancel context.CancelFunc
		if earlierCaller {
			ctx, cancel = context.WithTimeout(ctx, 25*time.Millisecond)
			defer cancel()
		}
		started := time.Now()
		identity, err := provider.ReauthenticationExchange(ctx, callback(t), verifier(t), testNonce, testNow.Add(-time.Second), testNow.Add(100*time.Millisecond))
		requireReauthenticationError(t, err, oauth.Unknown)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 500*time.Millisecond || identity.Subject() != "" {
			t.Fatal("active exchange escaped original/caller deadline or lost attempted ambiguity")
		}
	}
}

func requireReauthenticationError(t *testing.T, err error, kind oauth.ErrorKind) {
	t.Helper()
	var classified *oauth.Error
	if !errors.As(err, &classified) || classified.Kind() != kind {
		t.Fatalf("freshness disposition mismatch: %v", err)
	}
}
func minTimeForReauthenticationTest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func mustJSONReauthenticationIdentity(t *testing.T, identity oauth.ProviderIdentity) []byte {
	t.Helper()
	wire, err := json.Marshal(identity)
	if err != nil {
		t.Fatal("identity metadata serialization failed")
	}
	return wire
}
