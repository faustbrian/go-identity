package ssohttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

func TestProviderEnableHTTPSAMLOriginalCustodyAndSafeResult(t *testing.T) {
	c, owner, rate, request := providerEnableFixture(t)
	c.TrustedProtocol = "saml"
	owner.result.Provider.Protocol = "saml"
	h, _ := providerEnableRouter(t, c)
	want := fmt.Sprintf("{\"providerID\":\"configured-provider\",\"version\":4,\"enabled\":true,\"completion\":{\"commandID\":%q,\"outcome\":\"committed\"}}\n", owner.result.Completion.Binding.CommandID)
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(providerEnableBody))
		if w.Code != http.StatusOK || w.Body.String() != want {
			t.Fatalf("status=%d: %s", w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("enablement changed session delivery or caching")
		}
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-provider-enable"))
	wantKey, _ := key.Digest([32]byte{1})
	gotKey, _ := owner.request.Key.Digest([32]byte{1})
	if gotKey != wantKey || owner.request.ProviderID != "configured-provider" || owner.request.ExpectedVersion != 3 || owner.request.Domain != "enable.example.com" || owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.operation != providerEnableOperation || rate.user != "directory-owner" {
		t.Fatal("lost original SAML request custody or current quota identity")
	}
}

func TestProviderEnableHTTPSAMLRejectsForeignOrUncommittedResult(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*sso.ProviderEnableResult)
	}{
		{"OIDC", func(r *sso.ProviderEnableResult) { r.Provider.Protocol = "oidc" }},
		{"OAuth2", func(r *sso.ProviderEnableResult) { r.Provider.Protocol = "oauth2" }},
		{"unknown protocol", func(r *sso.ProviderEnableResult) { r.Provider.Protocol = "SAML" }},
		{"disabled", func(r *sso.ProviderEnableResult) { r.Provider.Enabled = false }},
		{"organization", func(r *sso.ProviderEnableResult) { r.Provider.OrganizationID = "other" }},
		{"provider", func(r *sso.ProviderEnableResult) { r.Provider.ID = "other" }},
		{"version", func(r *sso.ProviderEnableResult) { r.Provider.Version = 5 }},
		{"domain", func(r *sso.ProviderEnableResult) { r.Provider.VerifiedDomains = []string{"other.example.com"} }},
		{"mapping", func(r *sso.ProviderEnableResult) { r.Provider.MappingVersion = 0 }},
		{"tenant", func(r *sso.ProviderEnableResult) { r.Completion.Binding.TenantID = "other" }},
		{"user", func(r *sso.ProviderEnableResult) { r.Completion.Binding.UserID = "other" }},
		{"actor", func(r *sso.ProviderEnableResult) { r.Completion.Binding.ActorID = "other" }},
		{"operation", func(r *sso.ProviderEnableResult) { r.Completion.Binding.OperationID = directoryStart }},
		{"record", func(r *sso.ProviderEnableResult) { r.Completion.Binding.RecordID = "other" }},
		{"before version", func(r *sso.ProviderEnableResult) { r.Completion.Feature.BeforeVersion = 2 }},
		{"after version", func(r *sso.ProviderEnableResult) { r.Completion.Feature.AfterVersion = 5 }},
		{"unknown", func(r *sso.ProviderEnableResult) { r.Completion.Outcome = identity.CommitOutcomeUnknown }},
		{"missing receipt", func(r *sso.ProviderEnableResult) { r.Completion.Feature = nil }},
		{"missing command", func(r *sso.ProviderEnableResult) { r.Completion.Binding.CommandID = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, _, request := providerEnableFixture(t)
			c.TrustedProtocol = "saml"
			owner.result.Provider.Protocol = "saml"
			tc.mutate(&owner.result)
			h, _ := providerEnableRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerEnableBody))
			if w.Code != http.StatusServiceUnavailable || w.Body.String() != "{\"error\":\"unavailable\"}\n" {
				t.Fatalf("unbound SAML output: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestProviderEnableHTTPSAMLPreservesDenialsAndDeadlines(t *testing.T) {
	for _, failure := range []string{"cookie", "csrf", "origin", "quota", "conflict", "expired observation", "canceled request", "caller protocol"} {
		t.Run(failure, func(t *testing.T) {
			c, owner, rate, request := providerEnableFixture(t)
			c.TrustedProtocol = "saml"
			owner.result.Provider.Protocol = "saml"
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
			want, nativeCalls := http.StatusServiceUnavailable, 1
			switch failure {
			case "cookie":
				r.Header.Del("Cookie")
				want, nativeCalls = http.StatusForbidden, 0
			case "csrf":
				r.Header.Del("X-CSRF-Token")
				want, nativeCalls = http.StatusForbidden, 0
			case "origin":
				r.Header.Del("Origin")
				want, nativeCalls = http.StatusForbidden, 0
			case "quota":
				rate.err, rate.after = identityhttp.ErrRateLimited, 2*time.Second
				want, nativeCalls = http.StatusTooManyRequests, 0
			case "conflict":
				owner.err = sso.ErrConflict
				want = http.StatusConflict
			case "caller protocol":
				r = request(strings.TrimSuffix(providerEnableBody, "}") + `,"protocol":"saml"}`).WithContext(ctx)
				want, nativeCalls = http.StatusBadRequest, 0
			}
			h, _ := providerEnableRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want || owner.calls != nativeCalls || strings.Contains(w.Body.String(), "configured-provider") {
				t.Fatalf("status=%d native=%d: %s", w.Code, owner.calls, w.Body.String())
			}
			if want == http.StatusTooManyRequests && w.Header().Get("Retry-After") != "2" {
				t.Fatal("lost shared rate retry")
			}
		})
	}
}

func TestProviderEnableSAMLWireSelectsOnlyTrustedProfile(t *testing.T) {
	var baseline map[string]any
	for _, protocol := range []string{"", "oidc", "oauth2", "saml"} {
		t.Run(protocol, func(t *testing.T) {
			c, owner, _, _ := providerEnableFixture(t)
			c.TrustedProtocol = protocol
			feature, err := NewProviderEnableFeature(c)
			if err != nil {
				t.Fatal(err)
			}
			operations := feature.Operations()
			if len(operations) != 1 || operations[0].Route.Path != providerEnablePath || operations[0].Record.Idempotency != "keyed" || operations[0].Record.RatePolicy != "rate.admin" || owner.calls != 0 {
				t.Fatal("selected another operation or performed native work")
			}
			var definition map[string]any
			if json.Unmarshal(operations[0].Wire.Definition, &definition) != nil {
				t.Fatal("invalid selected wire")
			}
			profile := "OIDC"
			if protocol == "oauth2" {
				profile = "OAuth2"
			} else if protocol == "saml" {
				profile = "SAML"
			}
			if definition["summary"] != fmt.Sprintf("Enable one exact disabled static %s provider version", profile) || !strings.Contains(definition["description"].(string), "static "+profile+" protocol remain trusted native-owner configuration") {
				t.Fatal("wire advertises another profile")
			}
			if baseline == nil {
				baseline = definition
			}
			for _, field := range []string{"operationId", "security", "parameters", "requestBody"} {
				if !reflect.DeepEqual(definition[field], baseline[field]) {
					t.Fatal("protocol changed canonical wire", field)
				}
			}
			responses := definition["responses"].(map[string]any)
			baselineResponses := baseline["responses"].(map[string]any)
			for status, response := range responses {
				if status == "200" {
					if !reflect.DeepEqual(response.(map[string]any)["content"], baselineResponses[status].(map[string]any)["content"]) {
						t.Fatal("protocol changed committed projection")
					}
				} else if !reflect.DeepEqual(response, baselineResponses[status]) {
					t.Fatal("protocol changed denial wire", status)
				}
			}
		})
	}
}
