package identityhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func formPostNavigationOperation(t *testing.T, delivered *int) identityhttp.OperationDescriptor {
	t.Helper()
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/oauth", OperationID: "identity.oauth.callback-form-post", MaximumSerializedBytes: 8192,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFBoundOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			*delivered++
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.WriteHeader(http.StatusNoContent)
		}),
	})
	if err != nil {
		t.Fatal("cannot select the form_post callback", err)
	}
	op.Wire = &identityhttp.WireOperation{Definition: []byte(`{"operationId":"identity.oauth.callback-form-post","security":[],"responses":{"204":{"description":"Forwarded to the test handler"}}}`)}
	return op
}

func TestOAuthFormPostNavigationAdmitsOnlyTheProviderOrigin(t *testing.T) {
	const provider = "https://provider.example"
	const path = "/v1/oauth/callback/form-post"
	delivered := 0
	policy := routerPolicy()
	policy.CORS = []identityhttp.CORSRoutePolicy{{Method: http.MethodPost, Path: path, Credentials: identityhttp.CORSOAuthFormPostNavigation, Origins: []identityhttp.Origin{provider}}}
	h, _, err := identityhttp.NewRouter(policy, []identityhttp.OperationDescriptor{formPostNavigationOperation(t, &delivered)}, nil)
	if err != nil {
		t.Fatal("cannot compose form_post navigation", err)
	}
	for _, tc := range []struct {
		name, method, path, origin string
		preflight, forward         bool
	}{
		{name: "provider origin", method: "POST", path: path, origin: provider, forward: true},
		{name: "foreign origin", method: "POST", path: path, origin: "https://sender.example"},
		{name: "different method", method: "GET", path: path, origin: provider},
		{name: "CORS preflight", method: "OPTIONS", path: path, origin: provider, preflight: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := corsRequest(tc.method, tc.path, tc.origin)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.preflight {
				r.Header.Set("Access-Control-Request-Method", http.MethodPost)
			}
			before := delivered
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
				t.Fatal("form_post navigation granted cross-origin script access")
			}
			if tc.forward && (w.Code != http.StatusNoContent || delivered != before+1) || !tc.forward && (w.Code < 400 || delivered != before) {
				t.Fatalf("status %d, reached the callback = %v; want %v", w.Code, delivered != before, tc.forward)
			}
		})
	}
}

func TestOAuthFormPostNavigationRequiresItsExactProfile(t *testing.T) {
	delivered := 0
	op := formPostNavigationOperation(t, &delivered)
	for name, routes := range map[string][]identityhttp.CORSRoutePolicy{
		"no navigation policy": nil,
		"another path":         {{Method: http.MethodPost, Path: "/v1/oauth/callback", Credentials: identityhttp.CORSOAuthFormPostNavigation, Origins: []identityhttp.Origin{"https://provider.example"}}},
		"two origins":          {{Method: http.MethodPost, Path: "/v1/oauth/callback/form-post", Credentials: identityhttp.CORSOAuthFormPostNavigation, Origins: []identityhttp.Origin{"https://provider.example", "https://other.example"}}},
		"another profile":      {{Method: http.MethodPost, Path: "/v1/oauth/callback/form-post", Credentials: identityhttp.CORSSAMLPostNavigation, Origins: []identityhttp.Origin{"https://provider.example"}}},
	} {
		policy := routerPolicy()
		policy.CORS = routes
		if _, _, err := identityhttp.NewRouter(policy, []identityhttp.OperationDescriptor{op}, nil); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
