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
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// sharedLinkOwner attributes and completes a link at the shared callback.
type sharedLinkOwner struct {
	sources, callbacks int
	source             oauth.CallbackRateContext
	result             oauth.CallbackResult
	err                error
}

func (o *sharedLinkOwner) CallbackRateSource(context.Context, oauth.CallbackRequest) (oauth.CallbackRateContext, error) {
	o.sources++
	return o.source, nil
}

func (o *sharedLinkOwner) Callback(context.Context, oauth.CallbackRequest) (oauth.CallbackResult, error) {
	o.callbacks++
	return o.result, o.err
}

func serveShared(t *testing.T, c oauthhttp.Config, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := oauthhttp.NewCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// A link-start transaction at the shared callback completes through the
// link owner and redirects to its callback; a provider mismatch and the
// link owner's refusals are mapped without delivery.
func TestSharedCallbackCompletesLinksThroughTheLinkOwner(t *testing.T) {
	c, _, signin, _, r, _ := sharedCallbackFixture(t, "identity.account.link-start")
	link := &sharedLinkOwner{source: oauth.CallbackRateContext{ProviderID: "configured", TransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", Lifetime: 300e9}, result: linkedResult(t)}
	c.Callback = link
	w := serveShared(t, c, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://app.example/complete" || link.callbacks != 1 || signin.sources != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("the link was not completed at the shared callback", w.Code, w.Header())
	}
	for name, edit := range map[string]func(*sharedLinkOwner){
		"other provider": func(o *sharedLinkOwner) { o.source.ProviderID = "other" },
		"conflict":       func(o *sharedLinkOwner) { o.err = identity.ConflictError{} },
		"rate limited":   func(o *sharedLinkOwner) { o.err = identityhttp.ErrRateLimited },
		"no redirect":    func(o *sharedLinkOwner) { o.result = oauth.CallbackResult{} },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _, r, _ := sharedCallbackFixture(t, "identity.account.link-start")
			owner := &sharedLinkOwner{source: oauth.CallbackRateContext{ProviderID: "configured", TransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", Lifetime: 300e9}, result: linkedResult(t)}
			edit(owner)
			c.Callback = owner
			w := serveShared(t, c, r)
			requireRefusal(t, w, map[string]int{"other provider": 403, "conflict": 409, "rate limited": 429, "no redirect": 503}[name])
			if w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
				t.Fatal("a refused link was delivered", w.Code)
			}
		})
	}
	c, _, _, _, r, _ = sharedCallbackFixture(t, "identity.account.link-start")
	c.Callback = nil
	if w := serveShared(t, c, r); w.Code != http.StatusForbidden {
		t.Fatal("a link transaction was accepted without a link owner", w.Code)
	}
}

// Transport refusals at the shared callback happen before native routing.
func TestSharedCallbackRefusesOpenRequests(t *testing.T) {
	for name, mutate := range map[string]func(*http.Request){
		"post":           func(r *http.Request) { r.Method = http.MethodPost },
		"foreign host":   func(r *http.Request) { r.Host = "other.example" },
		"no flow cookie": func(r *http.Request) { dropCookie(r, "__Host-identity_flow") },
		"bad flow":       func(r *http.Request) { replaceCookie(r, "__Host-identity_flow", "short") },
		"no device":      func(r *http.Request) { dropCookie(r, "__Host-identity_device") },
		"bad device":     func(r *http.Request) { replaceCookie(r, "__Host-identity_device", strings.Repeat("A", 43)) },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, signin, _, r, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
			mutate(r)
			w := serveShared(t, c, r)
			requireRefusal(t, w, map[string]int{"post": 400, "foreign host": 403, "no flow cookie": 400, "bad flow": 400, "no device": 400, "bad device": 403}[name])
			if signin.callbacks != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatal("an open request reached signin completion", w.Code)
			}
		})
	}
	for name, mutate := range map[string]func(*http.Request){
		"no session":  func(r *http.Request) { dropCookie(r, "__Host-identity_session") },
		"bad session": func(r *http.Request) { replaceCookie(r, "__Host-identity_session", "short") },
	} {
		t.Run("link "+name, func(t *testing.T) {
			c, _, _, _, r, _ := sharedCallbackFixture(t, "identity.account.link-start")
			owner := &sharedLinkOwner{}
			c.Callback = owner
			mutate(r)
			if w := serveShared(t, c, r); w.Code != http.StatusBadRequest || owner.sources != 0 {
				t.Fatal("a link without its session reached attribution", w.Code)
			}
		})
	}
}

// The shared callback constructor refuses an incomplete signin selection
// and cookie policies that collide or are not Lax.
func TestSharedCallbackConstructorRefusals(t *testing.T) {
	strict, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteStrictMode})
	for name, edit := range map[string]func(*oauthhttp.Config){
		"no operations":    func(c *oauthhttp.Config) { c.Signin.Operations = nil },
		"no source":        func(c *oauthhttp.Config) { c.Signin.Source = nil },
		"no completion":    func(c *oauthhttp.Config) { c.Signin.Complete = nil },
		"no rate":          func(c *oauthhttp.Config) { c.Rate = nil },
		"no clock":         func(c *oauthhttp.Config) { c.Now = nil },
		"no audience":      func(c *oauthhttp.Config) { c.Signin.Audience = "" },
		"foreign callback": func(c *oauthhttp.Config) { c.CallbackAllowlist = []string{"https://evil.example/complete"} },
		"bad callback":     func(c *oauthhttp.Config) { c.CallbackAllowlist = []string{"not a url"} },
		"other redirect":   func(c *oauthhttp.Config) { c.Provider.RedirectURI = "https://app.example/elsewhere" },
		"strict session":   func(c *oauthhttp.Config) { c.Cookie = strict },
		"unnamed session":  func(c *oauthhttp.Config) { c.Cookie = session.CookiePolicy{} },
		"unnamed flow":     func(c *oauthhttp.Config) { c.Signin.FlowCookie = session.CookiePolicy{} },
		"unnamed device":   func(c *oauthhttp.Config) { c.Signin.Device.Cookie = session.CookiePolicy{} },
		"unnamed csrf":     func(c *oauthhttp.Config) { c.Signin.CSRFCookie = session.CSRFCookiePolicy{} },
		"device codec":     func(c *oauthhttp.Config) { c.Signin.Device.Keys = nil },
		"no network":       func(c *oauthhttp.Config) { c.Network = identityhttp.NetworkConfig{} },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _, _, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
			signin := *c.Signin
			c.Signin = &signin
			edit(&c)
			if _, err := oauthhttp.NewCallbackHandler(c); err == nil {
				t.Fatal("an incomplete shared callback was admitted")
			}
		})
	}
}

func dropCookie(r *http.Request, name string) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		if cookie.Name != name {
			r.AddCookie(cookie)
		}
	}
}

func replaceCookie(r *http.Request, name, value string) {
	dropCookie(r, name)
	r.AddCookie(&http.Cookie{Name: name, Value: value})
}

// requireRefusal pins a refusal's exact status and its matching JSON error
// code.
func requireRefusal(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	code := map[int]string{400: "invalid_request", 403: "denied", 409: "conflict", 429: "rate_limited", 503: "unavailable"}[status]
	var body struct{ Error string }
	if status == 0 || w.Code != status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != code {
		t.Fatal("the refusal was not pinned", status, w.Code, w.Body.String())
	}
}
