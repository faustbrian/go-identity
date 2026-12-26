package oauthhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
)

type oneTapLinkCallbackProbe struct {
	calls, completes int
	session          oauthhttp.OneTapLinkSession
	result           oauthhttp.OneTapLinkHTTPResult
	err              error
}

func oneTapLinkCallbackFixture(t *testing.T) (oauthhttp.OneTapAssertionCallbackConfig, *oneTapLinkCallbackProbe, *http.Request) {
	t.Helper()
	legacy, _, _, request, _ := oneTapCallbackHTTPFixture(t)
	legacy.Provider.ID, legacy.Provider.Issuer, legacy.Provider.GoogleAccounts = "test-issuer", "https://issuer.example", false
	p := &oneTapLinkCallbackProbe{result: oauthhttp.OneTapLinkHTTPResult{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Outcome: identity.CommitOutcomeCommitted}}
	config := oauthhttp.OneTapAssertionCallbackConfig{Network: legacy.Network, Provider: legacy.Provider, Rate: legacy.Rate, Cookie: legacy.Cookie, FlowCookie: legacy.FlowCookie, Device: legacy.Device, CSRFCookie: legacy.CSRFCookie, Origin: legacy.Origin, TenantID: legacy.TenantID, Audience: legacy.Audience, Now: legacy.Now, MaximumDuration: legacy.MaximumDuration,
		Complete: func(context.Context, oauthhttp.OneTapAssertionHTTPInput) (oauthhttp.OneTapCallbackHTTPResult, error) {
			p.completes++
			return oauthhttp.OneTapCallbackHTTPResult{}, identity.ForbiddenError{}
		},
		Link: func(ctx context.Context, in oauthhttp.OneTapAssertionHTTPInput, s oauthhttp.OneTapLinkSession) (oauthhttp.OneTapLinkHTTPResult, error) {
			p.calls++
			p.session = s
			if _, ok := ctx.Deadline(); !ok || len(in.Callback.Assertion.IDToken) == 0 || in.FlowCookie.Token() == "" {
				t.Fatal("link callback lost its bounded original input")
			}
			return p.result, p.err
		}}
	return config, p, request
}

func serveOneTapLinkCallback(t *testing.T, c oauthhttp.OneTapAssertionCallbackConfig, r *http.Request, withSession bool, csrf string) *httptest.ResponseRecorder {
	t.Helper()
	if withSession {
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	}
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	h, err := oauthhttp.NewAssertionOneTapCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const oneTapLinkTestCSRF = "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQA"

// A committed link answers 200 with its command and outcome and sets no
// cookie; the native owner receives the original session and token.
func TestOneTapLinkCallbackReportsACommittedLinkWithoutCredentials(t *testing.T) {
	c, p, r := oneTapLinkCallbackFixture(t)
	w := serveOneTapLinkCallback(t, c, r, true, oneTapLinkTestCSRF)
	var body struct {
		Status, CommitOutcome string
		CommandID             identity.CommandID
	}
	if w.Code != http.StatusOK || p.calls != 1 || p.completes != 0 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Status != "linked" || body.CommitOutcome != "committed" || body.CommandID != p.result.CommandID {
		t.Fatal("committed link was not reported", w.Code, w.Body.String())
	}
	if got, err := p.session.CSRFToken.Reveal(); err != nil || got != oneTapLinkTestCSRF || p.session.Session.Token() != strings.Repeat("A", 43) {
		t.Fatal("link callback did not receive the original session and token")
	}
	requireNoSigninCredentials(t, w)
}

// In-progress answers 202 with Retry-After, a conflict 409 and a denial 403,
// all without cookies.
func TestOneTapLinkCallbackMapsPendingAndRefusedOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result oauthhttp.OneTapLinkHTTPResult
		err    error
		status int
	}{
		{"in_progress", oauthhttp.OneTapLinkHTTPResult{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Outcome: identity.CommitOutcomeInProgress, RetryAfter: 2 * time.Second}, nil, http.StatusAccepted},
		{"conflict", oauthhttp.OneTapLinkHTTPResult{}, identity.ConflictError{}, http.StatusConflict},
		{"denied", oauthhttp.OneTapLinkHTTPResult{}, identity.ForbiddenError{}, http.StatusForbidden},
		{"uncommitted", oauthhttp.OneTapLinkHTTPResult{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Outcome: identity.CommitOutcomeNotCommitted}, nil, http.StatusServiceUnavailable},
	} {
		c, p, r := oneTapLinkCallbackFixture(t)
		p.result, p.err = tc.result, tc.err
		w := serveOneTapLinkCallback(t, c, r, true, oneTapLinkTestCSRF)
		if w.Code != tc.status || p.calls != 1 || (tc.status == http.StatusAccepted && w.Header().Get("Retry-After") != "2") {
			t.Fatal("link outcome mapped wrongly", tc.name, w.Code, w.Body.String())
		}
		requireNoSigninCredentials(t, w)
	}
}

// Without the session cookie the sign-in Complete serves the callback and the
// token header stays invalid; a session cookie without its token is denied.
func TestOneTapLinkCallbackKeepsSigninAndRequiresTheToken(t *testing.T) {
	c, p, r := oneTapLinkCallbackFixture(t)
	if w := serveOneTapLinkCallback(t, c, r, false, ""); w.Code != http.StatusForbidden || p.completes != 1 || p.calls != 0 {
		t.Fatal("sign-in callback changed with link selected", w.Code)
	}
	c, p, r = oneTapLinkCallbackFixture(t)
	if w := serveOneTapLinkCallback(t, c, r, false, oneTapLinkTestCSRF); w.Code != http.StatusBadRequest || p.completes != 0 || p.calls != 0 {
		t.Fatal("sign-in callback accepted a synchronizer token", w.Code)
	}
	c, p, r = oneTapLinkCallbackFixture(t)
	if w := serveOneTapLinkCallback(t, c, r, true, ""); w.Code != http.StatusForbidden || p.calls != 0 || p.completes != 0 {
		t.Fatal("session cookie without its token reached native work", w.Code)
	}
}

// The selected feature documents the link mode and serves it through the
// composed documented handler.
func TestOneTapLinkCallbackFeatureDocumentsAndServesLinkMode(t *testing.T) {
	c, p, r := oneTapLinkCallbackFixture(t)
	feature, err := oauthhttp.NewAssertionOneTapCallbackFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "One Tap", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	if text := string(document.JSON()); !strings.Contains(text, "X-CSRF-Token") || !strings.Contains(text, `"linked"`) {
		t.Fatal("document omitted the link mode")
	}
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	r.Header.Set("X-CSRF-Token", oneTapLinkTestCSRF)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || p.calls != 1 {
		t.Fatal("documented route did not serve the link mode", w.Code, w.Body.String())
	}
}
