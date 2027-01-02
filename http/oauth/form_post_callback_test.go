package oauthhttp_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// formPostOwner stops at the native form_post boundary.
type formPostOwner struct {
	result  oauth.SigninCallbackResult
	err     error
	calls   int
	sources int
	last    oauth.FormPostCallbackRequest
}

func (o *formPostOwner) FormPostCallbackRateSource(_ context.Context, r oauth.FormPostCallbackRequest) (oauth.CallbackRateContext, error) {
	o.sources++
	o.last = r
	return oauth.CallbackRateContext{ProviderID: "configured", TransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", Lifetime: 300e9}, nil
}

func (o *formPostOwner) FormPostCallback(_ context.Context, r oauth.FormPostCallbackRequest) (oauth.SigninCallbackResult, error) {
	o.calls++
	o.last = r
	return o.result, o.err
}

func formPostFeatureFixture(t *testing.T) (oauthhttp.FeatureConfig, *formPostOwner) {
	t.Helper()
	f, owner, _ := formPostFixture(t)
	return f, owner
}

func formPostFixture(t *testing.T) (oauthhttp.FeatureConfig, *formPostOwner, oauthhttp.Config) {
	t.Helper()
	start, _, _, _, _ := signinStartFixture(t)
	start.Provider.ResponseMode = "form_post"
	start.Provider.RedirectURI = string(start.Origin) + "/v1/oauth/callback/form-post"
	c, _, _, _, _, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	owner := &formPostOwner{}
	f := oauthhttp.FormPostCallbackConfig{Network: start.Network, Provider: start.Provider, Complete: owner, Rate: start.Rate, Cookie: c.Cookie, CSRFCookie: c.Signin.CSRFCookie, Origin: start.Origin, CallbackAllowlist: start.CallbackAllowlist, Audience: c.Signin.Audience, Now: start.Now, MaximumDuration: start.MaximumDuration}
	c.Provider = start.Provider
	return oauthhttp.FeatureConfig{SigninStart: &start, FormPostCallback: &f}, owner, c
}

func TestFormPostFeatureRoutesWithNavigationPolicy(t *testing.T) {
	config, _ := formPostFeatureFixture(t)
	feature, err := oauthhttp.NewFeature(config)
	if err != nil {
		t.Fatal(err)
	}
	policy := identityhttp.TransportPolicy{Network: config.SigninStart.Network, HandlerTimeout: config.SigninStart.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Form post", Version: "1"},
		CORS: []identityhttp.CORSRoutePolicy{{Method: http.MethodPost, Path: "/v1/oauth/callback/form-post", Credentials: identityhttp.CORSOAuthFormPostNavigation, Origins: []identityhttp.Origin{"https://issuer.example"}}}}
	if _, _, err := identityhttp.NewRouter(policy, feature.Operations(), nil); err != nil {
		t.Fatal("router", err)
	}
	policy.CORS = nil
	if _, _, err := identityhttp.NewRouter(policy, feature.Operations(), nil); err == nil {
		t.Fatal("form_post route accepted without its navigation policy")
	}
}

// setFrontchannel replaces the request's frontchannel cookie value.
func setFrontchannel(t *testing.T, r *http.Request, value string) {
	t.Helper()
	policy, err := session.NewFrontchannelCookiePolicy("/v1/oauth/callback/form-post")
	if err != nil {
		t.Fatal(err)
	}
	cookie, _ := policy.DeletionAttributes()
	r.Header.Del("Cookie")
	r.AddCookie(&http.Cookie{Name: cookie.Name, Value: value})
}

func formPostRequest(t *testing.T, form url.Values, mutate func(*http.Request)) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://app.example/v1/oauth/callback/form-post", strings.NewReader(form.Encode()))
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Origin", "https://issuer.example")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	policy, err := session.NewFrontchannelCookiePolicy("/v1/oauth/callback/form-post")
	if err != nil {
		t.Fatal(err)
	}
	cookie, _ := policy.DeletionAttributes()
	r.AddCookie(&http.Cookie{Name: cookie.Name, Value: strings.Repeat("B", 42) + "A"})
	if mutate != nil {
		mutate(r)
	}
	return r
}

func formPostSuccess() url.Values {
	return url.Values{"code": {"provider-code"}, "id_token": {"a.b.c"}, "state": {base64.RawURLEncoding.EncodeToString(make([]byte, 32))}, "iss": {"https://issuer.example"}}
}

func serveFormPost(t *testing.T, config oauthhttp.FeatureConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := oauthhttp.NewFormPostCallbackHandler(*config.FormPostCallback)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestFormPostCallbackDeliversFreshCommitAndSpendsTheCorrelationCookie(t *testing.T) {
	config, owner, callbackConfig := formPostFixture(t)
	result, _, _ := signinDeliveryResult(t, callbackConfig, session.BrowserSession)
	owner.result = result
	w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil))
	if w.Code != http.StatusSeeOther || owner.calls != 1 || owner.sources != 1 {
		t.Fatal("fresh form_post signin not delivered", w.Code, w.Body.String())
	}
	got := owner.last
	if !got.Callback.FormPost() || got.Correlation.Token() != strings.Repeat("B", 42)+"A" || got.TenantID != "tenant" || got.Origin != "https://app.example" || got.Network != "192.0.2.1" {
		t.Fatal("form_post request lost its scope or frontchannel custody")
	}
	sessionCookies, spent := 0, false
	for _, cookie := range w.Result().Cookies() {
		if cookie.Path == "/v1/oauth/callback/form-post" && cookie.Value == "" {
			spent = true
		} else if cookie.Value != "" {
			sessionCookies++
		}
	}
	if sessionCookies != 2 || !spent || w.Header().Get("Location") == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("form_post delivery cookies", sessionCookies, spent)
	}
}

func TestFormPostCallbackRefusesOpenRequests(t *testing.T) {
	for name, test := range map[string]struct {
		form   url.Values
		mutate func(*http.Request)
		status int
	}{
		"no frontchannel cookie": {formPostSuccess(), func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusForbidden},
		"64-byte bearer cookie":  {formPostSuccess(), func(r *http.Request) { setFrontchannel(t, r, strings.Repeat("B", 85)+"A") }, http.StatusForbidden},
		"padded correlation":     {formPostSuccess(), func(r *http.Request) { setFrontchannel(t, r, strings.Repeat("B", 42)+"A=") }, http.StatusForbidden},
		"noncanonical":           {formPostSuccess(), func(r *http.Request) { setFrontchannel(t, r, strings.Repeat("B", 43)) }, http.StatusForbidden},
		"foreign sender":         {formPostSuccess(), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, http.StatusForbidden},
		"application sender":     {formPostSuccess(), func(r *http.Request) { r.Header.Set("Origin", "https://app.example") }, http.StatusForbidden},
		"no sender":              {formPostSuccess(), func(r *http.Request) { r.Header.Del("Origin") }, http.StatusForbidden},
		"json body":              {formPostSuccess(), func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, http.StatusBadRequest},
		"idempotency key":        {formPostSuccess(), func(r *http.Request) { r.Header.Set("Idempotency-Key", "k") }, http.StatusBadRequest},
		"query":                  {formPostSuccess(), func(r *http.Request) { r.URL.RawQuery = "code=x"; r.RequestURI = r.URL.RequestURI() }, http.StatusBadRequest},
		"code without id_token":  {url.Values{"code": {"c"}, "state": {base64.RawURLEncoding.EncodeToString(make([]byte, 32))}, "iss": {"https://issuer.example"}}, nil, http.StatusBadRequest},
		"another issuer":         {func() url.Values { v := formPostSuccess(); v.Set("iss", "https://other.example"); return v }(), nil, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			config, owner, _ := formPostFixture(t)
			w := serveFormPost(t, config, formPostRequest(t, test.form, test.mutate))
			requireNoSigninCredentials(t, w)
			if w.Code != test.status || owner.calls != 0 || w.Header().Get("Location") != "" {
				t.Fatal("open form_post request reached completion", w.Code, owner.calls)
			}
		})
	}
}

func TestFormPostCallbackProjectsNativeRefusals(t *testing.T) {
	for name, test := range map[string]struct {
		err    error
		status int
	}{
		"definite refusal": {identity.ForbiddenError{}, http.StatusForbidden},
		"unknown outcome":  {identityhttp.ErrUnavailable, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			config, owner, _ := formPostFixture(t)
			owner.err = test.err
			w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil))
			requireNoSigninCredentials(t, w)
			if w.Code != test.status || w.Header().Get("Location") != "" {
				t.Fatal("native refusal projection", w.Code)
			}
		})
	}
}

func TestFormPostCallbackRequiresTheIssuerToServeAuthorization(t *testing.T) {
	config, _, _ := formPostFixture(t)
	f := *config.FormPostCallback
	f.Provider.AuthorizationEndpoint = "https://login.other.example/authorize"
	if _, err := oauthhttp.NewFormPostCallbackHandler(f); err == nil {
		t.Fatal("an authorization endpoint on another origin than the issuer was accepted")
	}
}

func TestFormPostCallbackRefusesAnOpaqueSender(t *testing.T) {
	config, owner, _ := formPostFixture(t)
	w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), func(r *http.Request) { r.Header.Set("Origin", "null") }))
	requireNoSigninCredentials(t, w)
	if w.Code != http.StatusForbidden || owner.calls != 0 {
		t.Fatal("an Origin: null sender reached completion", w.Code)
	}
}

// With MFAHandoff, a form_post signin's MFA challenge redirects to its
// callback with the continuation and hands the bearer over only in the
// handoff cookie, spending the correlation cookie; without it the challenge
// is refused and nothing is handed over.
func TestFormPostCallbackHandsOffTheMFAChallenge(t *testing.T) {
	config, owner, _ := formPostFixture(t)
	config.FormPostCallback.MFAHandoff = true
	challenge, wire := signinTokenMFAChallenge(t, config.FormPostCallback.Now(), config.FormPostCallback.CallbackAllowlist[0], true)
	owner.result = oauth.SigninCallbackResult{MFA: &challenge}
	w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil))
	location, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusSeeOther || err != nil || location.Query().Get("status") != "mfa_required" || location.Query().Get("challengeID") != "AwMDAwMDAwMDAwMDAwMDAw" || strings.Contains(location.String(), wire) || strings.Contains(w.Body.String(), wire) {
		t.Fatal("the form_post MFA challenge was not handed off", w.Code, w.Header().Get("Location"))
	}
	handedOff, spent := false, false
	for _, cookie := range w.Result().Cookies() {
		switch {
		case cookie.Name == oauthhttp.MFAHandoffCookie:
			handedOff = cookie.Value == wire && cookie.Path == oauthhttp.MFAHandoffPath && cookie.Secure && cookie.HttpOnly && cookie.SameSite == http.SameSiteLaxMode && cookie.MaxAge > 0
		case cookie.Path == "/v1/oauth/callback/form-post" && cookie.Value == "":
			spent = true
		default:
			t.Fatal("the form_post handoff issued another cookie", cookie.Name)
		}
	}
	if !handedOff || !spent {
		t.Fatal("form_post handoff cookies", handedOff, spent)
	}
	unselected, unselectedOwner, _ := formPostFixture(t)
	fresh, freshWire := signinTokenMFAChallenge(t, unselected.FormPostCallback.Now(), unselected.FormPostCallback.CallbackAllowlist[0], true)
	unselectedOwner.result = oauth.SigninCallbackResult{MFA: &fresh}
	w = serveFormPost(t, unselected, formPostRequest(t, formPostSuccess(), nil))
	if w.Code == http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "mfa_required") || strings.Contains(w.Body.String(), freshWire) {
		t.Fatal("an unselected form_post MFA handoff was delivered", w.Code)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == oauthhttp.MFAHandoffCookie {
			t.Fatal("an unselected form_post MFA handoff set its cookie")
		}
	}
}
