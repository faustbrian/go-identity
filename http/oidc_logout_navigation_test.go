package identityhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestOIDCLogoutPostNavigationAdmitsDestinationBoundFormArrivals(t *testing.T) {
	calls := 0
	op := oidcLogoutNavigationOperation(t, "identity.oauth-server.end-session-form", identityhttp.CSRFBoundOrigin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Location", "https://tenant.example/oauth2/end-session?continuation=local")
		w.WriteHeader(http.StatusSeeOther)
	}))
	policy := routerPolicy()
	policy.CORS = []identityhttp.CORSRoutePolicy{oidcLogoutNavigationPolicy()}
	h, document, err := identityhttp.NewRouter(policy, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal("cannot compose explicit logout form navigation", err)
	}
	var wire struct {
		Paths map[string]map[string]struct {
			OperationID string                     `json:"operationId"`
			Responses   map[string]json.RawMessage `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	selected := wire.Paths["/oauth2/end-session"]["post"]
	if selected.OperationID != op.Record.OperationID || selected.Responses["303"] == nil {
		t.Fatal("routed form arrival and documented confirmation navigation differ")
	}
	for _, origin := range []string{"", "null", "https://rp.example", "https://tenant.example"} {
		t.Run("origin="+origin, func(t *testing.T) {
			r := corsRequest(http.MethodPost, "/oauth2/end-session", origin)
			r.Host = "tenant.example"
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			before := calls
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusSeeOther || calls != before+1 || w.Header().Get("Location") != "https://tenant.example/oauth2/end-session?continuation=local" {
				t.Fatalf("arrival did not reach local confirmation owner: status %d, calls %d", w.Code, calls-before)
			}
			if w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Access-Control-Allow-Credentials") != "" || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatal("navigation acquired script access or emitted a session effect")
			}
		})
	}
}

func TestOIDCLogoutPostNavigationRequiresExplicitCanonicalPolicy(t *testing.T) {
	op := oidcLogoutNavigationOperation(t, "identity.oauth-server.end-session-form", identityhttp.CSRFBoundOrigin, http.NotFoundHandler())
	for _, tc := range []struct {
		name   string
		change func(*identityhttp.CORSRoutePolicy)
	}{
		{"ordinary CORS", func(p *identityhttp.CORSRoutePolicy) { p.Credentials = identityhttp.CORSNoCredentials }},
		{"One Tap profile", func(p *identityhttp.CORSRoutePolicy) { p.Credentials = identityhttp.CORSOneTapRedirectNavigation }},
		{"GET policy", func(p *identityhttp.CORSRoutePolicy) { p.Method = http.MethodGet }},
		{"confirmation policy", func(p *identityhttp.CORSRoutePolicy) { p.Path += "/continue" }},
		{"no destination", func(p *identityhttp.CORSRoutePolicy) { p.Origins = nil }},
		{"two destinations", func(p *identityhttp.CORSRoutePolicy) { p.Origins = append(p.Origins, "https://other.example") }},
		{"HTTP destination", func(p *identityhttp.CORSRoutePolicy) { p.Origins[0] = "http://tenant.example" }},
		{"script headers", func(p *identityhttp.CORSRoutePolicy) { p.AllowedHeaders = []string{"Content-Type"} }},
		{"script exposure", func(p *identityhttp.CORSRoutePolicy) { p.ExposedHeaders = []string{"Location"} }},
		{"preflight cache", func(p *identityhttp.CORSRoutePolicy) { p.MaxAge = time.Second }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := routerPolicy()
			route := oidcLogoutNavigationPolicy()
			tc.change(&route)
			policy.CORS = []identityhttp.CORSRoutePolicy{route}
			if _, _, err := identityhttp.NewRouter(policy, []identityhttp.OperationDescriptor{op}, nil); err == nil {
				t.Fatal("composed logout form with an incompatible navigation policy")
			}
		})
	}
	if _, _, err := identityhttp.NewRouter(routerPolicy(), []identityhttp.OperationDescriptor{op}, nil); err == nil {
		t.Fatal("logout form composed without explicit navigation policy")
	}
	for _, id := range []string{"identity.oauth-server.end-session", "identity.oauth-server.end-session-continue"} {
		t.Run(id, func(t *testing.T) {
			mode := identityhttp.CSRFBoundOrigin
			if id == "identity.oauth-server.end-session-continue" {
				mode = identityhttp.CSRFExactOrigin
			}
			sibling := oidcLogoutNavigationOperation(t, id, mode, http.NotFoundHandler())
			policy := routerPolicy()
			route := oidcLogoutNavigationPolicy()
			route.Method, route.Path = sibling.Route.Method, sibling.Route.Path
			policy.CORS = []identityhttp.CORSRoutePolicy{route}
			if _, _, err := identityhttp.NewRouter(policy, []identityhttp.OperationDescriptor{sibling}, nil); err == nil {
				t.Fatal("logout form navigation profile composed on another operation")
			}
		})
	}
}

func TestOIDCLogoutPostNavigationKeepsMethodMediaAndDestinationBounds(t *testing.T) {
	calls := 0
	op := oidcLogoutNavigationOperation(t, "identity.oauth-server.end-session-form", identityhttp.CSRFBoundOrigin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusSeeOther)
	}))
	policy := routerPolicy()
	policy.Network.TenantHosts = append(policy.Network.TenantHosts, identityhttp.TenantHost{Host: "other.example", TenantID: "tenant-b"})
	policy.CORS = []identityhttp.CORSRoutePolicy{oidcLogoutNavigationPolicy()}
	h, _, err := identityhttp.NewRouter(policy, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, path, host, media string
		preflight                       bool
	}{
		{"other tenant", http.MethodPost, "/oauth2/end-session", "other.example", "application/x-www-form-urlencoded", false},
		{"public realm", http.MethodPost, "/oauth2/end-session", "login.example", "application/x-www-form-urlencoded", false},
		{"JSON", http.MethodPost, "/oauth2/end-session", "tenant.example", "application/json", false},
		{"missing form media", http.MethodPost, "/oauth2/end-session", "tenant.example", "", false},
		{"query", http.MethodPost, "/oauth2/end-session?client_id=rp", "tenant.example", "application/x-www-form-urlencoded", false},
		{"empty query", http.MethodPost, "/oauth2/end-session?", "tenant.example", "application/x-www-form-urlencoded", false},
		{"unselected GET", http.MethodGet, "/oauth2/end-session", "tenant.example", "application/x-www-form-urlencoded", false},
		{"preflight", http.MethodOptions, "/oauth2/end-session", "tenant.example", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := corsRequest(tc.method, tc.path, "https://rp.example")
			r.Host = tc.host
			if tc.media != "" {
				r.Header.Set("Content-Type", tc.media)
			}
			if tc.preflight {
				r.Header.Set("Access-Control-Request-Method", http.MethodPost)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || calls != 0 || w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Access-Control-Allow-Methods") != "" {
				t.Fatalf("unsupported arrival reached owner or gained script access: status %d, calls %d", w.Code, calls)
			}
		})
	}
}

func TestOIDCLogoutPostNavigationLeavesGETAndConfirmationPolicyUnchanged(t *testing.T) {
	for _, spec := range []struct {
		id   string
		mode identityhttp.CSRFMode
	}{
		{"identity.oauth-server.end-session", identityhttp.CSRFBoundOrigin},
		{"identity.oauth-server.end-session-continue", identityhttp.CSRFExactOrigin},
	} {
		t.Run(spec.id, func(t *testing.T) {
			calls := 0
			op := oidcLogoutNavigationOperation(t, spec.id, spec.mode, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(http.StatusOK)
			}))
			h, _, err := identityhttp.NewRouter(routerPolicy(), []identityhttp.OperationDescriptor{op}, nil)
			if err != nil {
				t.Fatal("sibling no longer composes without a form-navigation profile", err)
			}
			for _, origin := range []string{"https://rp.example", "null", "https://tenant.example"} {
				r := corsRequest(op.Route.Method, op.Route.Path, origin)
				r.Host = "tenant.example"
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				want := http.StatusForbidden
				if origin == "https://tenant.example" {
					want = http.StatusOK
				}
				if w.Code != want || w.Header().Get("Access-Control-Allow-Origin") != "" {
					t.Fatalf("sibling Origin policy changed: status %d, want %d", w.Code, want)
				}
			}
			if calls != 1 {
				t.Fatalf("sibling received %d calls, want only its same-origin call", calls)
			}
		})
	}
}

func oidcLogoutNavigationPolicy() identityhttp.CORSRoutePolicy {
	return identityhttp.CORSRoutePolicy{Method: http.MethodPost, Path: "/oauth2/end-session", Credentials: identityhttp.CORSOIDCLogoutPostNavigation,
		Origins: []identityhttp.Origin{"https://tenant.example"}}
}

func oidcLogoutNavigationOperation(t *testing.T, id string, mode identityhttp.CSRFMode, handler http.Handler) identityhttp.OperationDescriptor {
	t.Helper()
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "oauth-server/oidc", OperationID: id, Handler: handler, MaximumSerializedBytes: 32768,
		CSRF: identityhttp.CSRFPolicy{Mode: mode, RefererFallback: identityhttp.RefererFallbackDeny},
	})
	if err != nil {
		t.Fatal(err)
	}
	status := "200"
	if id == "identity.oauth-server.end-session-form" {
		status = "303"
	}
	op.Wire = &identityhttp.WireOperation{Definition: []byte(`{"operationId":"` + id + `","responses":{"` + status + `":{"description":"Local browser confirmation"}}}`)}
	return op
}
