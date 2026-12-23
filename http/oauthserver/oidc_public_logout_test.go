package oauthserverhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	password "github.com/faustbrian/go-password/v2"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// These seams stop at native logout custody. They can prove non-mutating HTTP
// arrival and confirmation admission, not issued-hint or durable session effects.
// The Reference PostgreSQL consumer owns original-versus-sibling revocation.
type publicOIDCLogoutBoundaryStore struct {
	*oidcReadStore
	attempts int
}

func (*publicOIDCLogoutBoundaryStore) EndSessionSelected() bool { return true }

func (s *publicOIDCLogoutBoundaryStore) EndSession(context.Context, oauth.EndSessionExecution) (oauth.EndSessionResult, error) {
	s.attempts++
	return oauth.EndSessionResult{}, oauth.ErrAccessDenied
}

type publicOIDCLogoutSigning struct{ *oidcReadSigning }

func (s publicOIDCLogoutSigning) VerificationSigningKey(_ context.Context, kid string) (oauth.PublicSigningKey, error) {
	for _, key := range s.keys {
		if key.Kid == kid {
			return key, nil
		}
	}
	return oauth.PublicSigningKey{}, oauth.ErrAccessDenied
}

func publicOIDCLogoutFixture(t *testing.T) (OIDCReadFeatureConfig, OIDCLogoutConfig, *publicOIDCLogoutBoundaryStore) {
	t.Helper()
	var childConfig oidc.Config
	c, reads, keys, _ := oidcReadFixtureForProfile(t, []string{"openid"}, transport.PublicCodeGrantProfile, func(config *oidc.Config) { childConfig = *config })
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-oidc_csrf", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(unusedAPIKeySessionReader{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: childConfig.Clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := oauth.NewPlatformOwner("platform")
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read"})
	secret, err := password.NewSecret([]byte(strings.Repeat("A", 43)))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier("web-client", 1, secret)
	secret.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	store := &publicOIDCLogoutBoundaryStore{oidcReadStore: reads}
	issuer := childConfig.Issuer.String()
	core, err := oauth.NewService(oauth.Config{AccessFormat: oauth.AccessFormatOpaque, 
		Issuer: childConfig.Issuer, Environment: "test", Resource: "https://resource.example", Scopes: scopes, OIDCScopes: c.Service.Scopes(),
		Clients: []oauth.Client{
			{ID: "web-client", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Redirects: []string{"https://client.example/cb"}, Scopes: []string{"openid"}, Resource: "https://resource.example"},
			{ID: "public-client", Owner: owner, Version: 1, Public: true, AuthenticationMethod: "none", Redirects: []string{"https://client.example/cb"}, Scopes: []string{"openid"}, Resource: "https://resource.example"},
		},
		ClientSecrets: []oauth.ClientSecretVerifier{verifier},
		Discovery:     oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer + "/oauth2/authorize", TokenEndpoint: issuer + "/oauth2/token", RevocationEndpoint: issuer + "/oauth2/revoke"},
		Clock:         childConfig.Clock, MaximumDuration: time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour,
	}, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := oauth.NewSigningAuthority(childConfig.Clock, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	childConfig.Signing, err = oauth.NewSigningService(authority, publicOIDCLogoutSigning{keys})
	if err != nil {
		t.Fatal(err)
	}
	childConfig.EndSessionEndpoint, childConfig.SessionCookie = issuer+logoutArrivalPath, cookie
	c.Service, err = oidc.NewService(childConfig, core)
	if err != nil {
		t.Fatal(err)
	}
	continuationKeys, err := keyring.New(map[string][]byte{"logout-fixture": bytes.Repeat([]byte{92}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	continuation, err := envelope.NewService(continuationKeys)
	if err != nil {
		t.Fatal(err)
	}
	return c, OIDCLogoutConfig{SessionCookie: cookie, CSRFCookie: csrf, Continuation: continuation, ContinuationKeyReference: "logout-fixture", Now: childConfig.Clock.Now}, store
}

func publicOIDCLogoutRouter(t *testing.T, c OIDCReadFeatureConfig, logout OIDCLogoutConfig) http.Handler {
	t.Helper()
	feature, err := NewPublicOIDCReadFeatureWithLogout(t.Context(), c, logout)
	if err != nil {
		t.Fatal("explicit public logout did not compose with native logout", err)
	}
	navigation := []identityhttp.CORSRoutePolicy{{
		Method:      http.MethodPost,
		Path:        logoutArrivalPath,
		Credentials: identityhttp.CORSOIDCLogoutPostNavigation,
		Origins:     []identityhttp.Origin{"https://issuer.example"},
	}}
	return publicOIDCSelectedRouter(t, c, feature, navigation)
}

func publicOIDCSelectedRouter(t *testing.T, c OIDCReadFeatureConfig, feature identityhttp.Feature, cors []identityhttp.CORSRoutePolicy) http.Handler {
	t.Helper()
	features := append(slices.Clone(c.ProtocolFeatures), feature)
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: features})
	if err != nil {
		t.Fatal("selected public OIDC operation descriptors did not compose", err)
	}
	handler, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, CORS: cors, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Public OIDC logout", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("selected public OIDC router and navigation policy did not compose", err)
	}
	return handler
}

func TestPublicOIDCLogoutPublishesTheExplicitPairedEndpoint(t *testing.T) {
	c, logout, store := publicOIDCLogoutFixture(t)
	handler := publicOIDCLogoutRouter(t, c, logout)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, oidcReadRequest("discovery-oidc", ""))
	var metadata oidc.Discovery
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &metadata) != nil ||
		metadata.EndSessionEndpoint != "https://issuer.example/oauth2/end-session" || metadata.IntrospectionEndpoint != "" ||
		!slices.Equal(metadata.TokenEndpointAuthMethodsSupported, []string{"client_secret_basic", "none"}) ||
		!slices.Equal(metadata.RevocationEndpointAuthMethodsSupported, metadata.TokenEndpointAuthMethodsSupported) {
		t.Fatal("public discovery did not preserve native public authentication and the selected logout endpoint", w.Code)
	}
	if store.attempts != 0 {
		t.Fatal("constructing or reading public logout discovery reached the session mutation boundary")
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, wireRequest("introspect", "token=not-a-selector", ""))
	if w.Code != http.StatusNotFound {
		t.Fatal("explicit public logout enabled introspection", w.Code)
	}
}

func TestPublicOIDCLogoutRequiresBothExplicitSelections(t *testing.T) {
	c, logout, _ := publicOIDCLogoutFixture(t)
	if feature, err := NewPublicOIDCReadFeature(t.Context(), c); err == nil || feature.ID() != "" {
		t.Fatal("plain public read selection silently enabled advertised native logout")
	}
	if feature, err := NewOIDCReadFeatureWithLogout(t.Context(), c, logout); err == nil || feature.ID() != "" {
		t.Fatal("Basic-only logout selection accepted a public-none issuer")
	}
	plain, _, _, _ := oidcReadFixtureForProfile(t, []string{"openid"}, transport.PublicCodeGrantProfile)
	if feature, err := NewPublicOIDCReadFeatureWithLogout(t.Context(), plain, logout); err == nil || feature.ID() != "" {
		t.Fatal("HTTP public logout selection created absent native logout authority")
	}
	if feature, err := NewPublicOIDCReadFeatureWithLogout(t.Context(), c, OIDCLogoutConfig{}); err == nil || feature.ID() != "" {
		t.Fatal("public logout selected a partial feature without the existing browser owners")
	}
	feature, err := NewPublicOIDCReadFeature(t.Context(), plain)
	if err != nil {
		t.Fatal(err)
	}
	handler := publicOIDCSelectedRouter(t, plain, feature, nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, publicOIDCLogoutRequest(http.MethodGet, logoutArrivalPath, "", "", "", ""))
	if w.Code != http.StatusNotFound {
		t.Fatal("plain public read selection enabled RP logout without explicit selection", w.Code)
	}
}

func publicOIDCLogoutRequest(method, target, body, origin, browser, csrf string) *http.Request {
	var request *http.Request
	if method == http.MethodPost {
		request = httptest.NewRequest(method, target, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		request = httptest.NewRequest(method, target, nil)
	}
	request.Host, request.TLS, request.RemoteAddr = "issuer.example", &tls.ConnectionState{}, "198.51.100.7:1234"
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	if browser != "" {
		request.AddCookie(&http.Cookie{Name: "__Host-session", Value: browser})
	}
	if csrf != "" {
		request.AddCookie(&http.Cookie{Name: "__Host-oidc_csrf", Value: csrf})
	}
	return request
}

func TestPublicOIDCLogoutArrivalAndLandingDoNotEndASession(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			c, logout, store := publicOIDCLogoutFixture(t)
			handler := publicOIDCLogoutRouter(t, c, logout)
			browserToken, err := session.NewToken(32)
			if err != nil {
				t.Fatal(err)
			}
			browser, err := browserToken.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			csrfToken, err := session.NewCSRFToken()
			if err != nil {
				t.Fatal(err)
			}
			csrf, err := csrfToken.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			parameters := url.Values{"id_token_hint": {"header.payload.signature"}, "client_id": {"public-client"}, "post_logout_redirect_uri": {"https://client.example/signed-out"}, "state": {"original +/=%?"}}
			target, body, origin := logoutArrivalPath+"?"+parameters.Encode(), "", ""
			arrivalBrowser, arrivalCSRF := browser, csrf
			if method == http.MethodPost {
				target, body, origin = logoutArrivalPath, parameters.Encode(), "https://client.example"
				arrivalBrowser, arrivalCSRF = "", ""
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, publicOIDCLogoutRequest(method, target, body, origin, arrivalBrowser, arrivalCSRF))
			arrival := w.Result()
			landing, err := url.Parse(arrival.Header.Get("Location"))
			if w.Code != http.StatusSeeOther || err != nil || landing.IsAbs() || landing.Host != "" || landing.Path != logoutArrivalPath ||
				len(landing.Query()) != 1 || landing.Query().Get("continue") == "" || len(arrival.Cookies()) != 0 || store.attempts != 0 {
				t.Fatal("RP arrival did not remain a non-mutating local continuation", w.Code)
			}
			if got := arrival.Header.Get("Referrer-Policy"); got != "no-referrer" {
				t.Fatalf("RP arrival committed Referrer-Policy %q; want no-referrer outside the confirmation landing", got)
			}
			for _, value := range []string{parameters.Get("id_token_hint"), parameters.Get("post_logout_redirect_uri"), parameters.Get("state")} {
				if strings.Contains(landing.String(), value) {
					t.Fatal("local landing disclosed relying-party logout input")
				}
			}
			w = httptest.NewRecorder()
			handler.ServeHTTP(w, publicOIDCLogoutRequest(http.MethodGet, landing.String(), "", "", browser, csrf))
			confirmationPage := w.Result()
			if w.Code != http.StatusOK || len(confirmationPage.Cookies()) != 0 || store.attempts != 0 ||
				!strings.Contains(w.Body.String(), `method="post" action="/oauth2/end-session/continue"`) ||
				!strings.Contains(w.Body.String(), `name="continuation" value="`+landing.Query().Get("continue")+`"`) ||
				!strings.Contains(w.Body.String(), `name="csrf" value="`+csrf+`"`) {
				t.Fatal("local landing did not retain the original synchronizer in an explicit non-mutating confirmation", w.Code)
			}
			if got := confirmationPage.Header.Get("Referrer-Policy"); got != "strict-origin" {
				t.Fatalf("local confirmation landing committed Referrer-Policy %q; want strict-origin so its form retains the issuer Origin", got)
			}
			if got := confirmationPage.Header.Get("Cache-Control"); got != "no-store" {
				t.Fatalf("local confirmation landing committed Cache-Control %q; want no-store", got)
			}
			form := url.Values{"continuation": {landing.Query().Get("continue")}, "csrf": {csrf}}
			for _, denied := range []struct {
				name, origin, body, media string
				includeCSRF               bool
			}{
				{name: "missing issuer origin", includeCSRF: true, body: `{"error":"origin_or_csrf_denied"}`, media: "application/json"},
				{name: "relying-party origin", origin: "https://client.example", includeCSRF: true, body: "identity.http.origin_denied\n", media: "text/plain; charset=utf-8"},
				{name: "missing original form synchronizer", origin: "https://issuer.example", body: `{"error":"origin_or_csrf_denied"}`, media: "application/json"},
			} {
				t.Run(denied.name, func(t *testing.T) {
					confirmation := form.Encode()
					if !denied.includeCSRF {
						confirmation = url.Values{"continuation": {form.Get("continuation")}}.Encode()
					}
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, publicOIDCLogoutRequest(http.MethodPost, logoutConfirmPath, confirmation, denied.origin, browser, csrf))
					denial := response.Result()
					if denial.StatusCode != http.StatusForbidden || response.Body.String() != denied.body || denial.Header.Get("Content-Type") != denied.media {
						t.Fatalf("confirmation did not retain the expected admission-layer denial: status %d; want 403 with %q and %s", denial.StatusCode, denied.body, denied.media)
					}
					if len(denial.Cookies()) != 0 || denial.Header.Get("Location") != "" || store.attempts != 0 {
						t.Fatal("denied confirmation mutated native logout or projected cookies or a redirect")
					}
					if got := denial.Header.Get("Referrer-Policy"); got != "no-referrer" {
						t.Fatalf("denied confirmation committed Referrer-Policy %q; want no-referrer outside the confirmation landing", got)
					}
				})
			}
		})
	}
}
