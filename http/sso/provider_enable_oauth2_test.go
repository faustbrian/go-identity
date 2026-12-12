package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

func TestProviderEnableHTTPOAuth2OriginalCustodyAndSafeResult(t *testing.T) {
	c, owner, rate, request := providerEnableFixture(t)
	c.TrustedProtocol = "oauth2"
	owner.result.Provider.Protocol = "oauth2"
	h, document := providerEnableRouter(t, c)
	var first string
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(providerEnableBody))
		if w.Code != http.StatusOK {
			t.Fatalf("got %d: %s", w.Code, w.Body.String())
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result) != 4 || string(result["providerID"]) != `"configured-provider"` || string(result["version"]) != "4" || string(result["enabled"]) != "true" {
			t.Fatalf("unexpected result: %s", w.Body.String())
		}
		if first != "" && first != w.Body.String() {
			t.Fatal("repeat changed original projection")
		}
		first = w.Body.String()
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || strings.Contains(first, "configured-organization") || strings.Contains(first, "enable.example.com") || strings.Contains(first, "oauth2") {
			t.Fatal("unexpected disclosure")
		}
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-provider-enable"))
	want, _ := key.Digest([32]byte{1})
	got, _ := owner.request.Key.Digest([32]byte{1})
	if got != want || owner.request.ProviderID != "configured-provider" || owner.request.ExpectedVersion != 3 || owner.request.Domain != "enable.example.com" || owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.operation != providerEnableOperation || rate.user != "directory-owner" {
		t.Fatal("lost original request custody or quota identity")
	}
	var doc map[string]any
	if json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("invalid document")
	}
	operation := doc["paths"].(map[string]any)[providerEnablePath].(map[string]any)["post"].(map[string]any)
	if !strings.Contains(operation["summary"].(string), "OAuth2") || strings.Contains(operation["description"].(string), "static OIDC") {
		t.Fatal("wire advertises another selected profile")
	}
	body := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if len(body["properties"].(map[string]any)) != 3 || body["additionalProperties"] != false {
		t.Fatal("OAuth2 changed canonical body")
	}
}

func TestProviderEnableHTTPTrustedProtocolIsExactAndNotCallerSelected(t *testing.T) {
	for _, configured := range []string{"", "oidc", "oauth2"} {
		for _, returned := range []string{"oidc", "oauth2", "saml"} {
			t.Run(configured+"/"+returned, func(t *testing.T) {
				c, owner, _, request := providerEnableFixture(t)
				c.TrustedProtocol = configured
				owner.result.Provider.Protocol = returned
				h, _ := providerEnableRouter(t, c)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, request(providerEnableBody))
				want := 503
				if returned == configured || configured == "" && returned == "oidc" {
					want = 200
				}
				if w.Code != want {
					t.Fatalf("got %d want %d: %s", w.Code, want, w.Body.String())
				}
				if want == 503 && w.Body.String() != "{\"error\":\"unavailable\"}\n" {
					t.Fatalf("noncanonical denial: %s", w.Body.String())
				}
			})
		}
	}
	for _, protocol := range []string{"oauth2", "oidc"} {
		t.Run("request/"+protocol, func(t *testing.T) {
			c, owner, _, request := providerEnableFixture(t)
			c.TrustedProtocol = "oauth2"
			owner.result.Provider.Protocol = "oauth2"
			h, _ := providerEnableRouter(t, c)
			w := httptest.NewRecorder()
			body := strings.TrimSuffix(providerEnableBody, "}") + `,"protocol":"` + protocol + `"}`
			h.ServeHTTP(w, request(body))
			if w.Code != 400 || owner.calls != 0 {
				t.Fatalf("caller protocol selected native work: %d %d", w.Code, owner.calls)
			}
		})
	}
	for _, protocol := range []string{"saml", "OIDC", "OAuth2", "oauth", " oidc"} {
		t.Run("config/"+protocol, func(t *testing.T) {
			c, owner, _, _ := providerEnableFixture(t)
			c.TrustedProtocol = protocol
			if _, err := NewProviderEnableFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) || owner.calls != 0 {
				t.Fatal("unsupported trusted protocol", err)
			}
		})
	}
}

func TestProviderEnableHTTPOAuth2PreservesDenialsAndDeadlines(t *testing.T) {
	for _, failure := range []string{"cookie", "csrf", "origin", "quota", "conflict", "unknown", "expired observation", "canceled request"} {
		t.Run(failure, func(t *testing.T) {
			c, owner, rate, request := providerEnableFixture(t)
			c.TrustedProtocol = "oauth2"
			owner.result.Provider.Protocol = "oauth2"
			now := c.Now()
			c.Now = func() time.Time { return now }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			owner.after = func(call context.Context) {
				if _, ok := call.Deadline(); !ok {
					t.Fatal("native call is unbounded")
				}
				if failure == "expired observation" {
					now = now.Add(30 * time.Second)
				}
				if failure == "canceled request" {
					cancel()
				}
			}
			r := request(providerEnableBody).WithContext(ctx)
			want, nativeCalls := 503, 1
			switch failure {
			case "cookie":
				r.Header.Del("Cookie")
				want, nativeCalls = 403, 0
			case "csrf":
				r.Header.Del("X-CSRF-Token")
				want, nativeCalls = 403, 0
			case "origin":
				r.Header.Del("Origin")
				want, nativeCalls = 403, 0
			case "quota":
				rate.err, rate.after = identityhttp.ErrRateLimited, 2*time.Second
				want, nativeCalls = 429, 0
			case "conflict":
				owner.err = sso.ErrConflict
				want = 409
			case "unknown":
				owner.result.Completion.Outcome = identity.CommitOutcomeUnknown
			}
			h, _ := providerEnableRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want || owner.calls != nativeCalls || strings.Contains(w.Body.String(), "configured-provider") {
				t.Fatalf("status=%d native=%d: %s", w.Code, owner.calls, w.Body.String())
			}
			if want == 429 && w.Header().Get("Retry-After") != "2" {
				t.Fatal("lost shared rate retry")
			}
		})
	}
}
