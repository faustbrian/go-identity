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

	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
)

// The challenger writes the native challenge, and the resource_metadata URL it
// names fetches the exact document mounted beside it on the same router.
func TestResourceChallengerPointsAtMountedDocument(t *testing.T) {
	c, m := resourceMetadataConfig(t, "https://issuer.example")
	op, challenger, err := NewProtectedResourceMetadataOperationWithChallenges(t.Context(), m)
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
	router := oauthDiscoveryRouter(t, c, feature)
	for name, row := range map[string]struct {
		err      error
		demanded string
		status   int
		code     string
	}{
		"missing token":      {oauth.ErrMissingResourceToken, "identity:read", http.StatusUnauthorized, ""},
		"invalid token":      {oauth.ErrInvalidResourceToken, "identity:read", http.StatusUnauthorized, "invalid_token"},
		"insufficient scope": {oauth.ErrInvalidScope, "identity:read", http.StatusForbidden, "insufficient_scope"},
	} {
		w := httptest.NewRecorder()
		challenger.Write(w, row.err, row.demanded)
		var body map[string]string
		if w.Code != row.status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != row.code || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("challenge response changed", name, w.Code, w.Body.String())
		}
		header := w.Header().Get("WWW-Authenticate")
		const prefix = `Bearer resource_metadata="`
		if !strings.HasPrefix(header, prefix) {
			t.Fatal("challenge lacks resource_metadata", name, header)
		}
		target := strings.TrimPrefix(header, prefix)
		target = target[:strings.IndexByte(target, '"')]
		if !strings.HasPrefix(target, "https://issuer.example/") {
			t.Fatal("resource_metadata names another origin", target)
		}
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, strings.TrimPrefix(target, "https://issuer.example"), nil)
		r.Host, r.RemoteAddr, r.TLS = "issuer.example", "198.51.100.7:1234", &tls.ConnectionState{}
		fetched := httptest.NewRecorder()
		router.ServeHTTP(fetched, r)
		want, err := m.Verifier.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{})
		var got oauth.ProtectedResourceMetadata
		if err != nil || fetched.Code != http.StatusOK || json.Unmarshal(fetched.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want.Metadata) {
			t.Fatal("resource_metadata does not fetch the mounted document", name, fetched.Code)
		}
	}
	unavailable := func(name string, w *httptest.ResponseRecorder) {
		t.Helper()
		var body map[string]string
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("WWW-Authenticate") != "" || w.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body) != 1 || body["error"] != "temporarily_unavailable" {
			t.Fatal("non-challenge failure response changed", name, w.Code, w.Body.String())
		}
	}
	for name, failure := range map[string]error{"unavailable": oauth.ErrUnavailable, "canceled": context.Canceled, "other": errors.New("other")} {
		w := httptest.NewRecorder()
		challenger.Write(w, failure, "identity:read")
		unavailable(name, w)
	}
	w := httptest.NewRecorder()
	challenger.Write(w, oauth.ErrInvalidScope, "identity:admin")
	unavailable("out-of-catalog demand", w)
	if op, challenger, err := NewProtectedResourceMetadataOperationWithChallenges(t.Context(), ProtectedResourceMetadataConfig{}); !errors.Is(err, identityhttp.ErrInvalidInput) || challenger != nil || op.Handler != nil {
		t.Fatal("challenger built without its mounted document", err)
	}
}
