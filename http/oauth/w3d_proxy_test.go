package oauthhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	oauthproxy "github.com/faustbrian/go-identity/oauth/proxy"
	"github.com/faustbrian/go-identity/session"
)

func TestW3DProxyForwardConstructorRefusals(t *testing.T) {
	for name, edit := range map[string]func(*oauthhttp.ProxyForwardConfig){
		"network": func(c *oauthhttp.ProxyForwardConfig) { c.Network = identityhttp.NetworkConfig{} },
		"non-canonical origin": func(c *oauthhttp.ProxyForwardConfig) {
			c.Origin, c.Provider.RedirectURI = "https://app.example:443", "https://app.example:443"+oauthhttp.ProxyForwardPath
		},
	} {
		t.Run(name, func(t *testing.T) {
			//glippy:ignore resource-not-closed -- borrowed rate is closed by signinStartFixture's registered cleanup
			c, probe, rate, _ := proxyForwardFixture(t)
			if _, err := oauthhttp.NewProxyForwardHandler(c); err != nil {
				t.Fatal("the canonical fixture was refused", err)
			}
			edit(&c)
			if h, err := oauthhttp.NewProxyForwardHandler(c); err == nil || h != nil {
				t.Fatal("an invalid composition was admitted")
			}
			if feature, err := oauthhttp.NewProxyForwardFeature(c); err == nil || len(feature.Operations()) != 0 {
				t.Fatal("an invalid composition was mounted as a feature")
			}
			if probe.lookupCalls != 0 || len(rate.requests) != 0 {
				t.Fatal("construction performed admission or native work")
			}
		})
	}
}

func TestW3DProxyForwardOriginalAttributionRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		edit    func(*proxyForwardProbe)
		status  int
		sources int
	}{
		"lookup outage":           {func(p *proxyForwardProbe) { p.lookupErr = identityhttp.ErrUnavailable }, http.StatusServiceUnavailable, 0},
		"foreign source provider": {func(p *proxyForwardProbe) { p.source.ProviderID = "other" }, http.StatusForbidden, 1},
		"invalid transaction":     {func(p *proxyForwardProbe) { p.source.TransactionID = "not a transaction" }, http.StatusForbidden, 1},
	} {
		t.Run(name, func(t *testing.T) {
			//glippy:ignore resource-not-closed -- borrowed rate is closed by signinStartFixture's registered cleanup
			c, probe, rate, request := proxyForwardFixture(t)
			tc.edit(probe)
			w := serveProxyForward(t, c, request)
			requireRefusal(t, w, tc.status)
			requireProxyForwardPrivate(t, w)
			if probe.lookupCalls != 1 || probe.sourceCalls != tc.sources || probe.handleCalls != 0 || len(rate.requests) != 1 {
				t.Fatal("a refused attribution reached the transaction budget or completion", len(rate.requests))
			}
		})
	}
}

// A cancellation just before the parsed state is borrowed refuses the
// request as unavailable, not malformed, before any rate debit or native
// lookup.
func TestW3DProxyForwardCancellationBeforeStateBorrow(t *testing.T) {
	//glippy:ignore resource-not-closed -- borrowed rate is closed by signinStartFixture's registered cleanup
	c, probe, rate, request := proxyForwardFixture(t)
	ctx, cancel := context.WithCancel(request.Context())
	defer cancel()
	restore := oauthhttp.SetProxyForwardLookupCheckpointForTest(func(context.Context) { cancel() })
	defer restore()
	w := serveProxyForward(t, c, request.WithContext(ctx))
	requireRefusal(t, w, http.StatusServiceUnavailable)
	requireProxyForwardPrivate(t, w)
	if probe.lookupCalls != 0 || probe.sourceCalls != 0 || probe.handleCalls != 0 || len(rate.requests) != 0 {
		t.Fatal("a cancelled state borrow reached admission")
	}
}

// A counted, audited Allow whose admission recheck fails, here because the
// clock moved backwards before the recheck, is unavailable and never reaches
// native completion.
func TestW3DProxyForwardAllowWithoutAdmissionIsUnavailable(t *testing.T) {
	c, probe, _, request := proxyForwardFixture(t)
	base, reads := c.Now(), 0
	c.Now = func() time.Time { reads++; return base }
	c.Risk, _ = proxyForwardRiskFixture(t, c, "allow")
	serveProxyForward(t, c, request.Clone(t.Context()))
	if probe.handleCalls != 1 {
		t.Fatal("the allowed control did not reach native completion")
	}
	recheck := reads
	//glippy:ignore resource-not-closed -- borrowed rate is closed by signinStartFixture's registered cleanup
	c, probe, rate, request := proxyForwardFixture(t)
	c.Now, _ = w3dSteppedClock(base, recheck, base.Add(-time.Second))
	var counted *proxyForwardRiskProbe
	c.Risk, counted = proxyForwardRiskFixture(t, c, "allow")
	w := serveProxyForward(t, c, request)
	requireRefusal(t, w, http.StatusServiceUnavailable)
	requireProxyForwardPrivate(t, w)
	if probe.handleCalls != 0 || counted.counts != 1 || counted.audits != 1 || len(rate.requests) != 2 {
		t.Fatal("an unadmitted Allow reached native completion or skipped accounting")
	}
}

func TestW3DProxyPreviewConstructorRefusals(t *testing.T) {
	strict, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteStrictMode})
	other, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_other", SameSite: http.SameSiteLaxMode})
	strictDevice, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteStrictMode})
	csrfNamedSession := mustCSRFCookie(t, "__Host-identity_session")
	for name, edit := range map[string]func(*oauthhttp.ProxyPreviewConfig){
		"endpoint":        func(c *oauthhttp.ProxyPreviewConfig) { c.Endpoint = "http://app.example/complete" },
		"root endpoint":   func(c *oauthhttp.ProxyPreviewConfig) { c.Endpoint = "https://app.example/" },
		"tenant":          func(c *oauthhttp.ProxyPreviewConfig) { c.TenantID = "" },
		"provider":        func(c *oauthhttp.ProxyPreviewConfig) { c.ProviderID = "" },
		"audience":        func(c *oauthhttp.ProxyPreviewConfig) { c.Audience = "" },
		"clock":           func(c *oauthhttp.ProxyPreviewConfig) { c.Now = nil },
		"completion":      func(c *oauthhttp.ProxyPreviewConfig) { c.Complete = nil },
		"short duration":  func(c *oauthhttp.ProxyPreviewConfig) { c.MaximumDuration = 0 },
		"long duration":   func(c *oauthhttp.ProxyPreviewConfig) { c.MaximumDuration = 21 * time.Second },
		"network":         func(c *oauthhttp.ProxyPreviewConfig) { c.Network = nil },
		"unnamed flow":    func(c *oauthhttp.ProxyPreviewConfig) { c.FlowCookie = session.CookiePolicy{} },
		"renamed flow":    func(c *oauthhttp.ProxyPreviewConfig) { c.FlowCookie = other },
		"strict flow":     func(c *oauthhttp.ProxyPreviewConfig) { c.FlowCookie = strict },
		"unnamed session": func(c *oauthhttp.ProxyPreviewConfig) { c.Cookie = session.CookiePolicy{} },
		"unnamed device":  func(c *oauthhttp.ProxyPreviewConfig) { c.Device.Cookie = session.CookiePolicy{} },
		"strict device":   func(c *oauthhttp.ProxyPreviewConfig) { c.Device.Cookie = strictDevice },
		"unnamed csrf":    func(c *oauthhttp.ProxyPreviewConfig) { c.CSRFCookie = session.CSRFCookiePolicy{} },
		"colliding csrf":  func(c *oauthhttp.ProxyPreviewConfig) { c.CSRFCookie = csrfNamedSession },
		"device codec":    func(c *oauthhttp.ProxyPreviewConfig) { c.Device.Keys = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _ := proxyPreviewFixture(t)
			if _, err := oauthhttp.NewProxyPreviewHandler(c); err != nil {
				t.Fatal("the canonical fixture was refused", err)
			}
			edit(&c)
			if h, err := oauthhttp.NewProxyPreviewHandler(c); err == nil || h != nil {
				t.Fatal("an invalid composition was admitted")
			}
		})
	}
}

func TestW3DProxyPreviewBrowserHandlerConstructorRefusals(t *testing.T) {
	c, _, _, _ := proxyPreviewFixture(t)
	if h, err := oauthhttp.NewProxyPreviewBrowserHandler(c, "https://other.example/account"); err == nil || h != nil {
		t.Fatal("a foreign success page was admitted")
	}
	c.Now = nil
	if h, err := oauthhttp.NewProxyPreviewBrowserHandler(c, "https://app.example/account"); err == nil || h != nil {
		t.Fatal("an invalid completion composition was admitted")
	}
}

func TestW3DProxyPreviewRefusesAMissingRequest(t *testing.T) {
	c, _, _, _ := proxyPreviewFixture(t)
	calls := 0
	c.Complete = func(context.Context, identity.PreAuthTransactionID, oauthproxy.PreviewCompletionRequest, string, string) (oauth.SigninCallbackResult, error) {
		calls++
		return oauth.SigninCallbackResult{}, nil
	}
	h, err := oauthhttp.NewProxyPreviewHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, nil)
	requireRefusal(t, w, http.StatusBadRequest)
	if calls != 0 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("a missing request reached completion or lost response protection")
	}
}

func TestW3DProxyPreviewBrowserRefusalsBeforeCompletion(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*http.Request)
		clock  bool
		status int
	}{
		"noncanonical flow": {func(r *http.Request) { replaceCookie(r, "__Host-identity_flow", "short") }, false, http.StatusBadRequest},
		"no device":         {func(r *http.Request) { dropCookie(r, "__Host-identity_device") }, false, http.StatusBadRequest},
		"bad device":        {func(r *http.Request) { replaceCookie(r, "__Host-identity_device", strings.Repeat("A", 43)) }, false, http.StatusForbidden},
		"device expires":    {func(*http.Request) {}, true, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, r, _ := proxyPreviewFixture(t)
			calls := 0
			c.Complete = func(context.Context, identity.PreAuthTransactionID, oauthproxy.PreviewCompletionRequest, string, string) (oauth.SigninCallbackResult, error) {
				calls++
				return oauth.SigninCallbackResult{}, nil
			}
			if tc.clock {
				// The device resolves at the first read and is rechecked at the second.
				c.Now, _ = w3dSteppedClock(c.Now(), 2, c.Now().Add(2*time.Hour))
			}
			tc.mutate(r)
			w := serveProxyPreview(t, c, r)
			requireRefusal(t, w, tc.status)
			requireNoSigninCredentials(t, w)
			if calls != 0 {
				t.Fatal("a refused browser reached native completion")
			}
		})
	}
}

func TestW3DProxyPreviewMapsCompletionUnavailable(t *testing.T) {
	c, _, r, _ := proxyPreviewFixture(t)
	calls := 0
	c.Complete = func(context.Context, identity.PreAuthTransactionID, oauthproxy.PreviewCompletionRequest, string, string) (oauth.SigninCallbackResult, error) {
		calls++
		return oauth.SigninCallbackResult{}, oauthproxy.CompletionUnavailable
	}
	w := serveProxyPreview(t, c, r)
	requireRefusal(t, w, http.StatusServiceUnavailable)
	requireNoSigninCredentials(t, w)
	if calls != 1 {
		t.Fatal("completion was not reached exactly once", calls)
	}
}
