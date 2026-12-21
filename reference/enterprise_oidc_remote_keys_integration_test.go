//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	authoidc "github.com/faustbrian/go-authentication/oidc/v2"
	httpclient "github.com/faustbrian/go-http-client/v2"
	"github.com/faustbrian/go-identity/reference"
	jose "github.com/go-jose/go-jose/v4"
)

func TestReferencePostgresEnterpriseOIDCDynamicKeysJourney(t *testing.T) {
	proof := &referenceEnterpriseOIDCDynamicKeysProof{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, organization: true,
		enterpriseOIDC: true, enterpriseOIDCDynamicKeys: proof})
}

// Only key-cache time advances. Native admission, signed-token validation and
// local-session time retain the genuine Reference clock.
type referenceEnterpriseOIDCKeyClock struct{ nanos atomic.Int64 }

func (c *referenceEnterpriseOIDCKeyClock) Now() time.Time { return time.Unix(0, c.nanos.Load()).UTC() }

type referenceEnterpriseOIDCDynamicKeysProof struct {
	clock *referenceEnterpriseOIDCKeyClock
	mu    sync.Mutex
	// mu owns provider signing-key replacement and the controlled metadata view.
	issuer      string
	unavailable bool
	discoveries atomic.Int32
	keys        atomic.Int32
}

func (p *referenceEnterpriseOIDCDynamicKeysProof) configure(t *testing.T, c *reference.StoreConfiguration, provider *referenceEnterpriseIssuer) {
	t.Helper()
	p.clock = &referenceEnterpriseOIDCKeyClock{}
	p.clock.nanos.Store(time.Now().UTC().UnixNano())
	p.issuer = provider.server.URL
	original := provider.server.Config.Handler
	provider.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			p.discoveries.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": p.issuer, "authorization_endpoint": provider.server.URL + "/authorize",
				"token_endpoint": provider.server.URL + "/token", "jwks_uri": provider.server.URL + "/keys",
				"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
				"id_token_signing_alg_values_supported": []string{"ES256", "RS256"},
			})
		case "/keys":
			p.keys.Add(1)
			if p.unavailable {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
				Key: &provider.key.PublicKey, KeyID: "reference-enterprise-key", Algorithm: "ES256", Use: "sig",
			}}})
		default:
			original.ServeHTTP(w, r)
		}
	})
	endpoint, err := url.Parse(provider.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(endpoint.Port(), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	// The loopback exception is confined to this exact TLS fixture origin.
	// The existing egress dialer still owns destination/address enforcement.
	egress, err := httpclient.NewEgressPolicy(httpclient.EgressOptions{
		AllowedHosts: []string{endpoint.Hostname()}, AllowedOrigins: []string{provider.server.URL},
		AllowedPorts: []uint16{uint16(port)}, AllowLoopback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := httpclient.NewTLSPolicy(httpclient.TLSOptions{RootCertificatesPEM: pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: provider.server.Certificate().Raw,
	})})
	if err != nil {
		t.Fatal(err)
	}
	client, err := httpclient.New(httpclient.Config{Egress: egress, TLS: trust, ProxyMode: httpclient.ProxyDisabled, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Error("close owned discovery transport", err)
		}
	})
	keys, err := authoidc.NewRemoteKeySet(t.Context(), authoidc.Config{
		Issuer: provider.server.URL, ClientID: enterpriseProviderClient, Algorithms: []string{"ES256"},
		Clock: p.clock, HTTPClient: client.HTTPClient(), DiscoveryTimeout: 3 * time.Second,
		MaxHTTPBodyBytes: 16 * 1024, MaxTokenBytes: 4096, MaxKeys: 2, MaxRefreshWaiters: 4,
		MinRefreshInterval: time.Second, MaxRefreshInterval: time.Second,
	})
	if err != nil {
		t.Fatal("construct public bounded discovery-backed signing collaborator", err)
	}
	c.EnterpriseOIDC.Completion.Profiles[0].Keys = keys
}

func (p *referenceEnterpriseOIDCDynamicKeysProof) prove(t *testing.T, ctx context.Context, base *http.Client, origin string, features reference.FeatureSet, provider *referenceEnterpriseIssuer, selected enterpriseProvisioned) {
	t.Helper()
	proveReferenceEnterpriseOIDCJourney(t, ctx, base, origin, features, provider, selected)
	if p.discoveries.Load() != 1 || p.keys.Load() != 1 {
		t.Fatal("fresh key-cache hits unexpectedly repeated initial discovery")
	}
	rotated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	provider.key = rotated
	p.mu.Unlock()
	p.clock.nanos.Add(int64(2 * time.Second))
	proveReferenceEnterpriseOIDCJourney(t, ctx, base, origin, features, provider, selected)
	if p.discoveries.Load() != 2 || p.keys.Load() != 2 {
		t.Fatal("rotated material did not refresh through the selected public cache")
	}
	provider.mux.Lock()
	previousClaims := provider.assertedClaims
	provider.assertedClaims = map[string]any{"iss": provider.server.URL + "/different-issuer"}
	provider.mux.Unlock()
	proveReferenceEnterpriseOIDCKeyDenial(t, ctx, base, origin, provider, selected, "wrong-token-issuer")
	provider.mux.Lock()
	provider.assertedClaims = previousClaims
	provider.mux.Unlock()
	if p.discoveries.Load() != 2 || p.keys.Load() != 2 {
		t.Fatal("wrong signed issuer changed the trusted key selection")
	}
	p.mu.Lock()
	p.unavailable = true
	p.mu.Unlock()
	p.clock.nanos.Add(int64(2 * time.Second))
	proveReferenceEnterpriseOIDCKeyDenial(t, ctx, base, origin, provider, selected, "stale-key-outage")
	if p.keys.Load() != 3 {
		t.Fatal("stale-key refusal did not reach the original failing JWKS endpoint")
	}
	p.mu.Lock()
	p.unavailable = false
	p.issuer = provider.server.URL + "/different-issuer"
	p.mu.Unlock()
	p.clock.nanos.Add(int64(2 * time.Second))
	proveReferenceEnterpriseOIDCKeyDenial(t, ctx, base, origin, provider, selected, "wrong-metadata-issuer")
	if p.discoveries.Load() != 4 || p.keys.Load() != 3 {
		t.Fatal("wrong issuer refresh did not fail before key retrieval")
	}
}

func proveReferenceEnterpriseOIDCKeyDenial(t *testing.T, ctx context.Context, base *http.Client, origin string, provider *referenceEnterpriseIssuer, selected enterpriseProvisioned, reason string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(path string, input any, output any) {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if path == "/v1/sso/signin-start" {
			request.Header.Set("Idempotency-Key", reason)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(output) != nil {
			t.Fatal("prepare genuine dynamic-key denial browser", reason, response.StatusCode)
		}
	}
	var flow struct{ FlowID string }
	post("/v1/session/preauth-issue", map[string]string{"method": "sso-oidc"}, &flow)
	var started struct{ AuthorizationURL, TransactionID string }
	post("/v1/sso/signin-start", map[string]string{"flowID": flow.FlowID, "commandID": string(enterpriseCommand(t)),
		"providerID": string(selected.provider), "callback": origin + "/enterprise/complete", "errorCallback": origin + "/enterprise/error"}, &started)
	external := *provider.server.Client()
	external.CheckRedirect = client.CheckRedirect
	authorization, err := external.Get(started.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = authorization.Body.Close()
	callback := authorization.Header.Get("Location")
	if authorization.StatusCode != http.StatusSeeOther || callback == "" {
		t.Fatal("provider did not return original dynamic-key callback")
	}
	posts := provider.posts.Load()
	for attempt := range 2 {
		response, err := client.Get(callback)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode == http.StatusSeeOther || len(response.Cookies()) != 0 || response.Header.Get("Location") != "" || provider.posts.Load() != posts+1 {
			t.Fatal("dynamic-key denial or replay disclosed session/continuation or repeated exchange", reason, attempt, response.StatusCode)
		}
	}
}
