package oauthhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
	"github.com/faustbrian/go-identity/session"
)

type oneTapLinkStartProbe struct {
	calls   int
	session oauthhttp.OneTapLinkSession
}

func oneTapLinkStartFixture(t *testing.T) (oauthhttp.OneTapStartConfig, *oneTapStartProbe, *oneTapLinkStartProbe, *http.Cookie) {
	t.Helper()
	c, anonymous, _, device, _ := oneTapStartFixture(t)
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	link := &oneTapLinkStartProbe{}
	c.SessionCookie = cookie
	c.StartLink = func(ctx context.Context, request onetap.BrowserStartRequest, s oauthhttp.OneTapLinkSession) (oauthhttp.OneTapStartHTTPResult, error) {
		link.calls++
		link.session = s
		return anonymous.start(ctx, request)
	}
	return c, anonymous, link, device
}

func oneTapLinkStartRequest(device *http.Cookie, withSession bool, csrf string) *http.Request {
	r := oneTapStartRequest(oneTapPromptBody, device)
	if withSession {
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	}
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	return r
}

// A signed-in browser's session cookie and synchronizer token select the
// native link start, which receives both; the browser projection and flow
// cookie are the same as an anonymous start.
func TestOneTapLinkStartPassesTheSignedInSession(t *testing.T) {
	c, anonymous, link, device := oneTapLinkStartFixture(t)
	csrf := strings.Repeat("Q", 42) + "A"
	w := serveOneTapStart(t, c, oneTapLinkStartRequest(device, true, csrf))
	if w.Code != http.StatusOK || link.calls != 1 || anonymous.calls != 1 || len(w.Result().Cookies()) != 1 {
		t.Fatal("signed-in start did not reach the native link start once", w.Code, link.calls)
	}
	got, err := link.session.CSRFToken.Reveal()
	if err != nil || got != csrf || link.session.Session.Token() != strings.Repeat("A", 43) {
		t.Fatal("link start did not receive the original session and token")
	}
}

// Only the explicit token header selects link mode. Without it the anonymous
// Start serves the request, even when a stale session cookie is present; with
// it but without a session cookie the request is refused, never signed in.
func TestOneTapLinkStartIsSelectedOnlyByTheToken(t *testing.T) {
	c, anonymous, link, device := oneTapLinkStartFixture(t)
	if w := serveOneTapStart(t, c, oneTapLinkStartRequest(device, false, "")); w.Code != http.StatusOK || link.calls != 0 || anonymous.calls != 1 {
		t.Fatal("anonymous start changed with link selected", w.Code)
	}
	c, anonymous, link, device = oneTapLinkStartFixture(t)
	if w := serveOneTapStart(t, c, oneTapLinkStartRequest(device, true, "")); w.Code != http.StatusOK || link.calls != 0 || anonymous.calls != 1 {
		t.Fatal("a stale session cookie turned sign-in into link mode", w.Code)
	}
	if w := serveOneTapStart(t, c, oneTapLinkStartRequest(device, false, strings.Repeat("Q", 42)+"A")); w.Code != http.StatusForbidden || link.calls != 0 || anonymous.calls != 1 {
		t.Fatal("link mode without a session fell back or reached native work", w.Code)
	}
}

// Without StartLink the session cookie is ignored and the token header stays
// invalid, and StartLink needs a distinct session cookie policy.
func TestOneTapLinkStartIsOptIn(t *testing.T) {
	c, anonymous, _, device, _ := oneTapStartFixture(t)
	if w := serveOneTapStart(t, c, oneTapLinkStartRequest(device, true, "")); w.Code != http.StatusOK || anonymous.calls != 1 {
		t.Fatal("unselected link changed anonymous start", w.Code)
	}
	if w := serveOneTapStart(t, c, oneTapLinkStartRequest(device, true, strings.Repeat("Q", 42)+"A")); w.Code != http.StatusBadRequest || anonymous.calls != 1 {
		t.Fatal("unselected link accepted a synchronizer token", w.Code)
	}
	bad, _, _, _ := oneTapLinkStartFixture(t)
	bad.SessionCookie = session.CookiePolicy{}
	if _, err := oauthhttp.NewOneTapStartHandler(bad); err == nil {
		t.Fatal("link start composed without a session cookie policy")
	}
	var _ identity.CommitOutcome
}

// The selected feature documents the link mode and serves it through the
// composed documented handler.
func TestOneTapLinkStartFeatureDocumentsAndServesLinkMode(t *testing.T) {
	c, _, link, device := oneTapLinkStartFixture(t)
	feature, err := oauthhttp.NewOneTapStartFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "One Tap", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			SecuritySchemes map[string]json.RawMessage `json:"securitySchemes"`
		} `json:"components"`
	}
	if json.Unmarshal(document.JSON(), &wire) != nil || wire.Components.SecuritySchemes["OneTapLinkSession"] == nil || !strings.Contains(string(wire.Paths["/v1/oauth/onetap-start"]["post"]), "X-CSRF-Token") {
		t.Fatal("document omitted the link mode")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, oneTapLinkStartRequest(device, true, strings.Repeat("Q", 42)+"A"))
	if w.Code != http.StatusOK || link.calls != 1 {
		t.Fatal("documented route did not serve the link mode", w.Code, w.Body.String())
	}
}
