package oauthserverhttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// Only the private HTTP/native semantic boundary is doubled. The Reference
// integration consumer uses the actual published signer, issuer and Work.
type preloginHTTPOwner struct {
	now                       time.Time
	begun, resumed, displayed int
	resume                    oauth.AuthorizationPreloginContinueRequest
	display                   oauth.ClientGetPublicPreloginRequest
}

func (n *preloginHTTPOwner) Begin(context.Context, oauth.AuthorizationPreloginRequest) (oauth.AuthorizationPreloginResult, error) {
	n.begun++
	return oauth.AuthorizationPreloginResult{}, oauth.ErrAccessDenied
}
func (n *preloginHTTPOwner) Authorize(_ context.Context, r oauth.AuthorizationPreloginContinueRequest) (oauth.AuthorizeResult, error) {
	n.resumed++
	n.resume = r
	continuation, _ := oauth.NewToken()
	return oauth.AuthorizeResult{Outcome: oauth.ConsentRequired, Continuation: continuation, ExpiresAt: n.now.Add(time.Minute), Request: oauth.AuthorizationRequest{ClientID: r.ClientID, Prompt: "consent", Scopes: []string{"openid"}}}, nil
}
func (n *preloginHTTPOwner) ClientGetPublicPrelogin(_ context.Context, r oauth.ClientGetPublicPreloginRequest) (oauth.ClientGetPublicPreloginResult, error) {
	n.displayed++
	n.display = r
	return oauth.ClientGetPublicPreloginResult{ClientID: r.ClientID}, nil
}

func TestAuthorizationPreloginHTTPDisplayIsCookieBoundHeaderOnlyAndMinimal(t *testing.T) {
	for _, variant := range []string{"selected", "missing-context", "duplicate-context", "query-context", "missing-cookie", "body", "foreign-host"} {
		t.Run(variant, func(t *testing.T) {
			router, native, _, _ := preloginHTTPFixture(t)
			const client = "managed.AQEBAQEBAQEBAQEBAQEBAQ"
			cookie, _ := session.NewToken(32)
			wire, _ := cookie.Reveal()
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authorizationPreloginDisplayPath+"?clientID="+client, nil)
			r.Host, r.RemoteAddr, r.TLS = "issuer.example", "192.0.2.1:1234", &tls.ConnectionState{}
			r.Header.Set(authorizationContextHeader, "original.signed.context")
			r.AddCookie(&http.Cookie{Name: session.OAuthAuthorizationPreAuthCookieName, Value: wire})
			switch variant {
			case "missing-context":
				r.Header.Del(authorizationContextHeader)
			case "duplicate-context":
				r.Header.Add(authorizationContextHeader, "other.signed.context")
			case "query-context":
				r.URL.RawQuery += "&authorize_context=original.signed.context"
			case "missing-cookie":
				r.Header.Del("Cookie")
			case "body":
				r.Header.Set("Content-Type", "application/json")
			case "foreign-host":
				r.Host = "other.example"
			}
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			if variant != "selected" {
				if w.Code == 200 || native.displayed != 0 || strings.Contains(w.Body.String(), client) {
					t.Fatal("foreign or ambiguous display reached native owner", w.Code)
				}
				return
			}
			var projection map[string]json.RawMessage
			if w.Code != 200 || native.displayed != 1 || native.display.Context != "original.signed.context" || native.display.Cookie == (session.Token{}) || native.display.TenantID != "tenant" || json.Unmarshal(w.Body.Bytes(), &projection) != nil || len(projection) != 1 || string(projection["client_id"]) != `"`+client+`"` || w.Header().Get("Cache-Control") != "no-store" || len(w.Result().Cookies()) != 0 {
				t.Fatal("selected display lost custody or disclosed extra metadata", w.Code)
			}
		})
	}
}

func preloginHTTPFixture(t *testing.T) (http.Handler, *preloginHTTPOwner, FeatureConfig, HumanAuthorizationConfig) {
	t.Helper()
	c, browser, _ := publicSilentAuthorizationFixture(t)
	native := &preloginHTTPOwner{now: c.Now()}
	base, err := NewFeatureWithPublicCode(t.Context(), c)
	if err != nil {
		t.Fatal("base public feature", err)
	}
	rate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: c.Rate.Shared, Namespace: "prelogin-unit", IdentifierKey: [32]byte{1}, Now: c.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal("shared auth limiter", err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	profile := &authorizationPreloginHTTPProfile{native: native, rate: rate}
	feature, err := newHumanAuthorizationFeature(t.Context(), c, browser, base, humanAuthorizationProfile{public: true, prelogin: profile})
	if err != nil {
		t.Fatal("selected browser feature", err)
	}
	feature, err = appendAuthorizationPreloginDisplay(t.Context(), c, feature, profile)
	if err != nil {
		t.Fatal("selected display feature", err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal("selected operation descriptors", err)
	}
	router, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Selected prelogin", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("selected router document", err)
	}
	return router, native, c, browser
}

func TestAuthorizationPreloginHTTPExplicitSelectionPreservesLegacyAnonymousBoundary(t *testing.T) {
	router, native, c, browser := preloginHTTPFixture(t)
	if _, err := NewFeatureWithPublicAuthorizationPrelogin(t.Context(), c, browser, AuthorizationPreloginConfig{}); err == nil {
		t.Fatal("nil selected native owner enabled browser prelogin")
	}
	r := humanAuthorizationRequest("")
	query := r.URL.Query()
	query.Set("client_id", "public-client")
	query.Set("scope", "openid")
	r.URL.RawQuery = query.Encode()
	r.RequestURI = r.URL.RequestURI()
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != 200 || native.begun != 0 || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), "authorize_context") || !strings.Contains(w.Body.String(), "login_required") {
		t.Fatalf("selected managed prelogin changed configured legacy login-required response: status=%d native_calls=%d", w.Code, native.begun)
	}
}

func TestAuthorizationPreloginHTTPResumeKeepsOriginalCookieSessionAndCSRF(t *testing.T) {
	for _, variant := range []string{"selected", "missing-flow", "duplicate-flow", "mixed-consent", "unknown-field", "missing-CSRF", "wrong-origin"} {
		t.Run(variant, func(t *testing.T) {
			router, native, _, _ := preloginHTTPFixture(t)
			cookie, _ := session.NewToken(32)
			cookieWire, _ := cookie.Reveal()
			browser, _ := session.NewToken(32)
			browserWire, _ := browser.Reveal()
			csrf, _ := session.NewCSRFToken()
			csrfWire, _ := csrf.Reveal()
			body := map[string]any{"client_id": "public-client", "authorize_context": "original.signed.context"}
			if variant == "mixed-consent" {
				body["approve"] = true
			}
			if variant == "unknown-field" {
				body["tenant"] = "foreign"
			}
			wire, _ := json.Marshal(body)
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/continue", strings.NewReader(string(wire)))
			r.Host, r.RemoteAddr, r.TLS = "issuer.example", "192.0.2.1:1234", &tls.ConnectionState{}
			r.Header.Set("Origin", "https://issuer.example")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CSRF-Token", csrfWire)
			r.AddCookie(&http.Cookie{Name: "__Host-session", Value: browserWire})
			if variant != "missing-flow" {
				r.AddCookie(&http.Cookie{Name: session.OAuthAuthorizationPreAuthCookieName, Value: cookieWire})
			}
			if variant == "duplicate-flow" {
				r.AddCookie(&http.Cookie{Name: session.OAuthAuthorizationPreAuthCookieName, Value: cookieWire})
			}
			if variant == "missing-CSRF" {
				r.Header.Del("X-CSRF-Token")
			}
			if variant == "wrong-origin" {
				r.Header.Set("Origin", "https://other.example")
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			if variant != "selected" {
				if w.Code == 200 || native.resumed != 0 || strings.Contains(w.Body.String(), "continuation") || len(w.Result().Cookies()) != 0 {
					t.Fatal("unbound/mixed continuation reached selected native owner", w.Code)
				}
				return
			}
			if w.Code != 200 || native.resumed != 1 || native.resume.Context != body["authorize_context"] || native.resume.Session.Token() != browserWire || native.resume.Cookie == (session.Token{}) || native.resume.CSRF == (session.CSRFToken{}) || native.resume.Origin != "https://issuer.example" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("selected login continuation lost actual original custody", w.Code)
			}
		})
	}
}
