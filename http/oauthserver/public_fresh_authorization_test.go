package oauthserverhttp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestPublicFreshAuthorizationHTTPMissingSessionReturnsLoginRequiredAndPreservesSilent(t *testing.T) {
	c, selected, store := publicSilentAuthorizationFixture(t)
	feature, err := NewFeatureWithPublicAuthorization(t.Context(), c, selected, PublicAuthorizationOptions{
		FreshAuthentication: true,
		Silent:              true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Public fresh authorization", Version: "1"},
	}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}

	wantSilentLocation := "https://client.example/cb?" + url.Values{
		"error": {"login_required"}, "state": {"original-state"}, "iss": {"https://issuer.example"},
	}.Encode()
	for _, tc := range []struct {
		prompt   string
		status   int
		body     string
		location string
	}{
		{prompt: "login", status: http.StatusOK, body: `{"outcome":"login_required"}`},
		{prompt: "none", status: http.StatusSeeOther, location: wantSilentLocation},
	} {
		t.Run(tc.prompt, func(t *testing.T) {
			request := humanAuthorizationRequest("")
			query := request.URL.Query()
			query.Set("client_id", "public-client")
			query.Set("scope", "openid")
			query.Set("prompt", tc.prompt)
			request.URL.RawQuery = query.Encode()
			request.RequestURI = request.URL.RequestURI()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, request)

			if w.Code != tc.status || w.Body.String() != tc.body || w.Header().Get("Location") != tc.location {
				t.Fatalf("missing-session prompt=%s must retain its native outcome: status=%d body=%q location=%q", tc.prompt, w.Code, w.Body.String(), w.Header().Get("Location"))
			}
			if w.Header().Get("Set-Cookie") != "" || store.authorizations != 0 || store.continuations != 0 {
				t.Fatal("missing current session must not create a session or authorization interaction")
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
				t.Fatal("missing-session authorization outcome must not be cached")
			}
			if tc.prompt == "login" {
				assertHumanAuthorizationInteractionSchema(t, doc, w)
			} else if w.Header().Get("Content-Type") != "" {
				t.Fatal("silent login_required redirect must not render an interaction")
			}
		})
	}
}
