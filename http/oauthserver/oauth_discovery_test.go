package oauthserverhttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
)

func oauthDiscoveryConfig(t *testing.T, c FeatureConfig) OAuthDiscoveryConfig {
	t.Helper()
	safe, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: c.Rate.Shared, Namespace: "oauth-discovery-safe", Now: c.Now, MaximumDuration: time.Second, EmergencyMaximumKeys: 32, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = safe.Close() })
	return OAuthDiscoveryConfig{Service: c.Service, Network: c.Network, SafeRate: safe, MaximumDuration: c.MaximumDuration}
}

func oauthDiscoveryRouter(t *testing.T, c FeatureConfig, feature identityhttp.Feature) http.Handler {
	t.Helper()
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "OAuth discovery", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func oauthDiscoveryRequest(method string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, oauthDiscoveryPath, nil)
	r.Host, r.RemoteAddr, r.TLS = "issuer.example", "198.51.100.7:1234", &tls.ConnectionState{}
	return r
}

// The selected route serves the exact native RFC8414 projection, no-store.
func TestOAuthDiscoveryServesNativeMetadata(t *testing.T) {
	for _, profile := range []string{"workload", "human"} {
		t.Run(profile, func(t *testing.T) {
			var c FeatureConfig
			var base identityhttp.Feature
			var err error
			if profile == "workload" {
				c, _, _ = featureFixture(t)
				base, err = NewFeature(t.Context(), c)
			} else {
				var selected HumanAuthorizationConfig
				c, selected, _, _, _, _ = humanAuthorizationFixture(t)
				base, err = NewFeatureWithHumanAuthorization(t.Context(), c, selected)
			}
			if err != nil {
				t.Fatal(err)
			}
			feature, err := NewFeatureWithOAuthDiscovery(t.Context(), base, oauthDiscoveryConfig(t, c))
			if err != nil {
				t.Fatal(err)
			}
			want, err := c.Service.DiscoveryOauth(t.Context(), oauth.DiscoveryOauthRequest{})
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			oauthDiscoveryRouter(t, c, feature).ServeHTTP(w, oauthDiscoveryRequest(http.MethodGet))
			var got oauth.DiscoveryOauthMetadata
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want.Metadata) || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
				t.Fatal("discovery did not serve the native metadata", w.Code, w.Body.String())
			}
			if (got.AuthorizationEndpoint != "") != (profile == "human") {
				t.Fatal("advertised authorization endpoint does not match the mounted routes")
			}
		})
	}
}

// Metadata is never served for a route set it does not describe.
func TestOAuthDiscoveryRejectsUnmountedOrMisconfiguredSelections(t *testing.T) {
	c, _, _ := featureFixture(t)
	d := oauthDiscoveryConfig(t, c)
	full, err := NewFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	noRevoke := c
	noRevoke.Revoke = false
	partial, err := NewFeature(t.Context(), noRevoke)
	if err != nil {
		t.Fatal(err)
	}
	human, _, _, _, _, _ := humanAuthorizationFixture(t)
	codeOnly, err := NewFeatureWithConfidentialCode(t.Context(), human)
	if err != nil {
		t.Fatal(err)
	}
	doubled, err := NewFeatureWithOAuthDiscovery(t.Context(), full, d)
	if err != nil {
		t.Fatal(err)
	}
	disabled, _, _ := featureFixture(t, func(config *oauth.Config) { config.Discovery = oauth.DiscoveryConfig{} })

	for name, attempt := range map[string]func() (identityhttp.Feature, error){
		"advertised revoke not mounted": func() (identityhttp.Feature, error) { return NewFeatureWithOAuthDiscovery(t.Context(), partial, d) },
		"advertised authorize not mounted": func() (identityhttp.Feature, error) {
			return NewFeatureWithOAuthDiscovery(t.Context(), codeOnly, oauthDiscoveryConfig(t, human))
		},
		"second discovery mount": func() (identityhttp.Feature, error) { return NewFeatureWithOAuthDiscovery(t.Context(), doubled, d) },
		"disabled native discovery": func() (identityhttp.Feature, error) {
			return NewFeatureWithOAuthDiscovery(t.Context(), full, OAuthDiscoveryConfig{Service: disabled.Service, Network: d.Network, SafeRate: d.SafeRate, MaximumDuration: d.MaximumDuration})
		},
		"zero feature": func() (identityhttp.Feature, error) {
			return NewFeatureWithOAuthDiscovery(t.Context(), identityhttp.Feature{}, d)
		},
		"missing safe rate": func() (identityhttp.Feature, error) {
			return NewFeatureWithOAuthDiscovery(t.Context(), full, OAuthDiscoveryConfig{Service: d.Service, Network: d.Network, MaximumDuration: d.MaximumDuration})
		},
		"unselected issuer host": func() (identityhttp.Feature, error) {
			network := d.Network
			network.PublicHosts = []string{"other.example"}
			return NewFeatureWithOAuthDiscovery(t.Context(), full, OAuthDiscoveryConfig{Service: d.Service, Network: network, SafeRate: d.SafeRate, MaximumDuration: d.MaximumDuration})
		},
	} {
		if feature, err := attempt(); !errors.Is(err, identityhttp.ErrInvalidInput) || len(feature.Operations()) != 0 {
			t.Fatal("unsound discovery selection accepted", name, err)
		}
	}
}

// The public route accepts only a bare HTTPS GET for the issuer origin.
func TestOAuthDiscoveryRejectsMalformedRequests(t *testing.T) {
	c, _, _ := featureFixture(t)
	base, err := NewFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	feature, err := NewFeatureWithOAuthDiscovery(t.Context(), base, oauthDiscoveryConfig(t, c))
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler
	for _, op := range feature.Operations() {
		if op.Record.OperationID == oauthDiscoveryOperation {
			handler = op.Handler
		}
	}
	if handler == nil {
		t.Fatal("discovery operation not mounted")
	}
	for name, row := range map[string]struct {
		request func() *http.Request
		status  int
	}{
		"post": {func() *http.Request { return oauthDiscoveryRequest(http.MethodPost) }, http.StatusMethodNotAllowed},
		"query": {func() *http.Request {
			r := oauthDiscoveryRequest(http.MethodGet)
			r.URL.RawQuery = "issuer=x"
			return r
		}, http.StatusBadRequest},
		"bearer": {func() *http.Request {
			r := oauthDiscoveryRequest(http.MethodGet)
			r.Header.Set("Authorization", "Bearer x")
			return r
		}, http.StatusBadRequest},
		"idempotency": {func() *http.Request {
			r := oauthDiscoveryRequest(http.MethodGet)
			r.Header.Set("Idempotency-Key", "k")
			return r
		}, http.StatusBadRequest},
		"body": {func() *http.Request {
			r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, oauthDiscoveryPath, strings.NewReader("x"))
			r.Host, r.RemoteAddr, r.TLS = "issuer.example", "198.51.100.7:1234", &tls.ConnectionState{}
			return r
		}, http.StatusBadRequest},
		"plain http": {func() *http.Request { r := oauthDiscoveryRequest(http.MethodGet); r.TLS = nil; return r }, http.StatusMisdirectedRequest},
		"other path": {func() *http.Request {
			r := oauthDiscoveryRequest(http.MethodGet)
			r.URL.Path = "/.well-known/openid-configuration"
			return r
		}, http.StatusNotFound},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, row.request())
		if w.Code != row.status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "issuer") {
			t.Fatal("malformed discovery request not rejected", name, w.Code)
		}
		if row.status == http.StatusMethodNotAllowed && w.Header().Get("Allow") != "GET" {
			t.Fatal("405 without Allow GET")
		}
	}
}

// Advertised public none authentication needs the mounted public token wire.
func TestOAuthDiscoveryRequiresMountedPublicAuthentication(t *testing.T) {
	public, publicSelected, _ := publicSilentAuthorizationFixture(t)
	publicFeature, err := NewFeatureWithPublicAuthorization(t.Context(), public, publicSelected, PublicAuthorizationOptions{Silent: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewFeatureWithOAuthDiscovery(t.Context(), publicFeature, oauthDiscoveryConfig(t, public)); err != nil {
		t.Fatal("public issuer with its own public wire rejected", err)
	}
	// Same routes as the public issuer, but token and revocation carry the
	// confidential-only wire, so advertised none would be a false promise.
	code, err := NewFeatureWithConfidentialCode(t.Context(), public)
	if err != nil {
		t.Fatal(err)
	}
	ops := code.Operations()
	for _, op := range publicFeature.Operations() {
		if op.Record.OperationID == "identity.oauth-server.authorize" || op.Record.OperationID == "identity.oauth-server.continue" {
			ops = append(ops, op)
		}
	}
	mixed, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: ops})
	if err != nil {
		t.Fatal(err)
	}
	if feature, err := NewFeatureWithOAuthDiscovery(t.Context(), mixed, oauthDiscoveryConfig(t, public)); !errors.Is(err, identityhttp.ErrInvalidInput) || len(feature.Operations()) != 0 {
		t.Fatal("public metadata served over a confidential-only token route", err)
	}
}

// Advertised grants and client methods must be what the token wire accepts,
// and introspection must be advertised exactly when it is mounted.
func TestOAuthDiscoveryMatchesAdvertisedGrantsAndIntrospection(t *testing.T) {
	exchange, _, _ := featureFixture(t, func(config *oauth.Config) { config.WorkloadExchange = &oauth.WorkloadExchangePolicy{} })
	credentialsOnly, err := NewFeature(t.Context(), exchange)
	if err != nil {
		t.Fatal(err)
	}
	if feature, err := NewFeatureWithOAuthDiscovery(t.Context(), credentialsOnly, oauthDiscoveryConfig(t, exchange)); !errors.Is(err, identityhttp.ErrInvalidInput) || len(feature.Operations()) != 0 {
		t.Fatal("advertised token exchange served over a client_credentials-only route", err)
	}
	withExchange, err := NewFeatureWithWorkloadExchange(t.Context(), exchange)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewFeatureWithOAuthDiscovery(t.Context(), withExchange, oauthDiscoveryConfig(t, exchange)); err != nil {
		t.Fatal("matching exchange grants rejected", err)
	}

	c, _, _ := featureFixture(t)
	noIntrospection := c
	noIntrospection.Introspect = false
	unmounted, err := NewFeature(t.Context(), noIntrospection)
	if err != nil {
		t.Fatal(err)
	}
	if feature, err := NewFeatureWithOAuthDiscovery(t.Context(), unmounted, oauthDiscoveryConfig(t, c)); !errors.Is(err, identityhttp.ErrInvalidInput) || len(feature.Operations()) != 0 {
		t.Fatal("advertised introspection without its route accepted", err)
	}
	mounted, err := NewFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	unadvertised, _, _ := featureFixture(t, func(config *oauth.Config) {
		config.OwningClientIntrospection = false
		config.Discovery.IntrospectionEndpoint = ""
	})
	if feature, err := NewFeatureWithOAuthDiscovery(t.Context(), mounted, oauthDiscoveryConfig(t, unadvertised)); !errors.Is(err, identityhttp.ErrInvalidInput) || len(feature.Operations()) != 0 {
		t.Fatal("mounted introspection without its metadata accepted", err)
	}
}
