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

type metadataOnlyReader struct{ t *testing.T }

func (r metadataOnlyReader) ReadResourceAccess(context.Context, string) (oauth.ResourceAccessProjection, error) {
	r.t.Fatal("metadata route read an access token")
	return oauth.ResourceAccessProjection{}, nil
}

func (r metadataOnlyReader) ReadSessionAccessResource(context.Context, string) (oauth.ResourceAccessProjection, error) {
	r.t.Fatal("metadata route read a session access token")
	return oauth.ResourceAccessProjection{}, nil
}

func resourceMetadataPolicy(t *testing.T, resource string) oauth.ResourceVerificationConfig {
	t.Helper()
	issuer, err := oauth.NewIssuer("https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	return oauth.ResourceVerificationConfig{Issuer: issuer, Environment: "test", TenantID: "tenant", ClientID: "machine", ClientVersion: 1, Resource: resource, Scopes: scopes, Clock: wireClock{time.Unix(1800000000, 0)}, MaximumDuration: time.Second}
}

func resourceMetadataConfig(t *testing.T, resource string) (FeatureConfig, ProtectedResourceMetadataConfig) {
	t.Helper()
	c, _, _ := featureFixture(t)
	verifier, err := oauth.NewResourceVerifier(resourceMetadataPolicy(t, resource), metadataOnlyReader{t})
	if err != nil {
		t.Fatal(err)
	}
	d := oauthDiscoveryConfig(t, c)
	return c, ProtectedResourceMetadataConfig{Verifier: verifier, Network: c.Network, SafeRate: d.SafeRate, MaximumDuration: c.MaximumDuration}
}

func resourceMetadataRequest(method, host string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, protectedResourceMetadataPath, nil)
	r.Host, r.RemoteAddr, r.TLS = host, "198.51.100.7:1234", &tls.ConnectionState{}
	return r
}

// The route serves the verifier's own RFC 9728 document on its origin only.
func TestProtectedResourceMetadataServesVerifierDocument(t *testing.T) {
	c, m := resourceMetadataConfig(t, "https://issuer.example")
	op, err := NewProtectedResourceMetadataOperation(t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	base, err := NewFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: base.ID(), Operations: append(base.Operations(), op)})
	if err != nil {
		t.Fatal(err)
	}
	want, err := m.Verifier.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	oauthDiscoveryRouter(t, c, feature).ServeHTTP(w, resourceMetadataRequest(http.MethodGet, "issuer.example"))
	var got oauth.ProtectedResourceMetadata
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want.Metadata) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("protected resource metadata not served", w.Code, w.Body.String())
	}
	for name, row := range map[string]struct {
		request *http.Request
		status  int
	}{
		"post": {resourceMetadataRequest(http.MethodPost, "issuer.example"), http.StatusMethodNotAllowed},
		"query": {func() *http.Request {
			r := resourceMetadataRequest(http.MethodGet, "issuer.example")
			r.URL.RawQuery = "resource=x"
			return r
		}(), http.StatusBadRequest},
		"bearer": {func() *http.Request {
			r := resourceMetadataRequest(http.MethodGet, "issuer.example")
			r.Header.Set("Authorization", "Bearer x")
			return r
		}(), http.StatusBadRequest},
		"idempotency": {func() *http.Request {
			r := resourceMetadataRequest(http.MethodGet, "issuer.example")
			r.Header.Set("Idempotency-Key", "k")
			return r
		}(), http.StatusBadRequest},
		"plain http": {func() *http.Request {
			r := resourceMetadataRequest(http.MethodGet, "issuer.example")
			r.TLS = nil
			return r
		}(), http.StatusMisdirectedRequest},
		"body": {func() *http.Request {
			r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, protectedResourceMetadataPath, strings.NewReader("x"))
			r.Host, r.RemoteAddr, r.TLS = "issuer.example", "198.51.100.7:1234", &tls.ConnectionState{}
			return r
		}(), http.StatusBadRequest},
		"content type": {func() *http.Request {
			r := resourceMetadataRequest(http.MethodGet, "issuer.example")
			r.Header.Set("Content-Type", "application/json")
			return r
		}(), http.StatusBadRequest},
		"wrong path": {func() *http.Request {
			r := resourceMetadataRequest(http.MethodGet, "issuer.example")
			r.URL.Path = "/.well-known/oauth-authorization-server"
			return r
		}(), http.StatusNotFound},
	} {
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, row.request)
		if w.Code != row.status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "authorization_servers") {
			t.Fatal("malformed metadata request not rejected", name, w.Code)
		}
		if row.status == http.StatusMethodNotAllowed && w.Header().Get("Allow") != "GET" {
			t.Fatal("405 without Allow: GET", name)
		}
	}
}

// A request reaching another selected origin never receives this resource's
// document, and unsound selections construct nothing.
func TestProtectedResourceMetadataRejectsForeignOriginAndUnsoundSelection(t *testing.T) {
	c, m := resourceMetadataConfig(t, "https://issuer.example")
	network := c.Network
	network.PublicHosts = append(network.PublicHosts, "other.example")
	m.Network = network
	op, err := NewProtectedResourceMetadataOperation(t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	op.Handler.ServeHTTP(w, resourceMetadataRequest(http.MethodGet, "other.example"))
	if w.Code != http.StatusMisdirectedRequest {
		t.Fatal("metadata served on a foreign origin", w.Code)
	}

	_, unselected := resourceMetadataConfig(t, "https://resource.example")
	private, err := oauth.NewSessionAccessResourceVerifier(resourceMetadataPolicy(t, "https://issuer.example"), metadataOnlyReader{t})
	if err != nil {
		t.Fatal(err)
	}
	_, base := resourceMetadataConfig(t, "https://issuer.example")
	for name, selection := range map[string]ProtectedResourceMetadataConfig{
		"unselected resource host": unselected,
		"session access verifier":  {Verifier: private, Network: base.Network, SafeRate: base.SafeRate, MaximumDuration: base.MaximumDuration},
		"missing verifier":         {Network: base.Network, SafeRate: base.SafeRate, MaximumDuration: base.MaximumDuration},
		"missing safe rate":        {Verifier: base.Verifier, Network: base.Network, MaximumDuration: base.MaximumDuration},
	} {
		if op, err := NewProtectedResourceMetadataOperation(t.Context(), selection); !errors.Is(err, identityhttp.ErrInvalidInput) || op.Handler != nil {
			t.Fatal("unsound metadata selection accepted", name, err)
		}
	}
}

// One issuer feature can carry both well-known documents on a shared origin:
// the resource names the co-mounted authorization server as its issuer.
func TestProtectedResourceMetadataSharesOriginWithAuthorizationServerDiscovery(t *testing.T) {
	c, m := resourceMetadataConfig(t, "https://issuer.example")
	base, err := NewFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := NewFeatureWithOAuthDiscovery(t.Context(), base, oauthDiscoveryConfig(t, c))
	if err != nil {
		t.Fatal(err)
	}
	op, err := NewProtectedResourceMetadataOperation(t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: shared.ID(), Operations: append(shared.Operations(), op)})
	if err != nil {
		t.Fatal(err)
	}
	router := oauthDiscoveryRouter(t, c, feature)
	read := func(path string, into any) {
		t.Helper()
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		r.Host, r.RemoteAddr, r.TLS = "issuer.example", "198.51.100.7:1234", &tls.ConnectionState{}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), into) != nil {
			t.Fatal("shared-origin document unavailable", path, w.Code)
		}
	}
	var authorization oauth.DiscoveryOauthMetadata
	read(oauthDiscoveryPath, &authorization)
	var resource oauth.ProtectedResourceMetadata
	read(protectedResourceMetadataPath, &resource)
	if resource.Resource != "https://issuer.example" || !reflect.DeepEqual(resource.AuthorizationServers, []string{authorization.Issuer}) {
		t.Fatal("resource metadata does not name the co-mounted authorization server", resource, authorization.Issuer)
	}
}
