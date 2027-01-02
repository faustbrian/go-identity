package oauthhttp_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// formPostLinkOwner stops at the native form_post link boundary.
type formPostLinkOwner struct {
	isLink                       bool
	transactionErr, sourceErr    error
	sealed                       oauth.EncryptedIdentityResult
	sealErr                      error
	result                       oauth.CallbackResult
	completeErr                  error
	transactions, sources, seals int
	completes                    int
	raw                          string
	last                         oauth.FormPostCallbackRequest
	complete                     oauth.FormPostLinkCompleteRequest
}

func (o *formPostLinkOwner) FormPostLinkTransaction(_ context.Context, r oauth.FormPostCallbackRequest) (bool, error) {
	o.transactions++
	o.last = r
	return o.isLink, o.transactionErr
}

func (o *formPostLinkOwner) FormPostLinkCallbackRateSource(_ context.Context, r oauth.FormPostCallbackRequest) (oauth.CallbackRateContext, error) {
	o.sources++
	o.last = r
	if o.sourceErr != nil {
		return oauth.CallbackRateContext{}, o.sourceErr
	}
	return oauth.CallbackRateContext{ProviderID: "configured", TransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", Lifetime: 5 * time.Minute}, nil
}

func (o *formPostLinkOwner) SealFormPostLinkResult(_ context.Context, r oauth.FormPostCallbackRequest, raw string) (oauth.EncryptedIdentityResult, error) {
	o.seals++
	o.last, o.raw = r, raw
	return o.sealed, o.sealErr
}

func (o *formPostLinkOwner) CompleteFormPostLink(_ context.Context, r oauth.FormPostLinkCompleteRequest) (oauth.CallbackResult, error) {
	o.completes++
	o.complete = r
	return o.result, o.completeErr
}

var sealedLinkResult = oauth.EncryptedIdentityResult(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("sealed", 40))))

// formPostLinkFixture composes a form_post provider for both signin and
// explicit links, with the link callback at GET /v1/oauth/callback.
func formPostLinkFixture(t *testing.T) (oauthhttp.FeatureConfig, *formPostOwner, *formPostLinkOwner) {
	t.Helper()
	f, signin, callback := formPostFixture(t)
	link := &formPostLinkOwner{isLink: true, sealed: sealedLinkResult}
	f.FormPostCallback.Link = link
	start := oauthhttp.Config{Network: callback.Network, Provider: callback.Provider, Start: startProbe{}, Sessions: sessionProbe{}, Rate: callback.Rate, Cookie: callback.Cookie, Origin: callback.Origin, CallbackAllowlist: callback.CallbackAllowlist, PolicyRevision: 9, Now: callback.Now, MaximumDuration: callback.MaximumDuration}
	back := oauthhttp.Config{Network: callback.Network, Provider: callback.Provider, Rate: callback.Rate, Cookie: callback.Cookie, Origin: callback.Origin, CallbackAllowlist: callback.CallbackAllowlist, Now: callback.Now, MaximumDuration: callback.MaximumDuration, FormPostLink: link}
	f.LinkStart, f.Callback = &start, &back
	return f, signin, link
}

func linkResultCookie(w *httptest.ResponseRecorder) (set string, cleared bool, others int) {
	for _, value := range w.Header().Values("Set-Cookie") {
		switch {
		case strings.HasPrefix(value, "__Secure-identity_oauth_link_result=;") || strings.HasPrefix(value, "__Secure-identity_oauth_link_result=; "):
			cleared = true
		case strings.HasPrefix(value, "__Secure-identity_oauth_link_result="):
			set = value
		default:
			others++
		}
	}
	return set, cleared, others
}

func TestFormPostLinkCallbackSealsTheLinkAndRedirectsToTheCallback(t *testing.T) {
	config, signin, link := formPostLinkFixture(t)
	w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil))
	set, cleared, others := linkResultCookie(w)
	want := "__Secure-identity_oauth_link_result=" + string(sealedLinkResult) + "; Path=/v1/oauth/callback; Max-Age=60; HttpOnly; Secure; SameSite=Lax"
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://app.example/v1/oauth/callback" || set != want || cleared || others != 1 {
		t.Fatal("link transaction was not sealed into the result cookie", w.Code, w.Header())
	}
	if w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("link 303 is cacheable or leaks its referrer")
	}
	if !strings.Contains(strings.Join(w.Header().Values("Set-Cookie"), "\n"), "Max-Age=0") {
		t.Fatal("the frontchannel correlation cookie was not spent")
	}
	if link.transactions != 1 || link.sources != 1 || link.seals != 1 || link.completes != 0 || signin.sources != 0 || signin.calls != 0 {
		t.Fatal("a link transaction reached the signin owner or completed at the POST")
	}
	if link.raw != formPostSuccess().Encode() || link.last.Correlation.Token() != strings.Repeat("B", 42)+"A" || link.last.TenantID != "tenant" || link.last.Origin != "https://app.example" || link.last.Network != "192.0.2.1" {
		t.Fatal("the seal lost the exact form body or its request scope")
	}
}

func TestFormPostLinkCallbackKeepsSigninTransactionsOnTheSigninOwner(t *testing.T) {
	config, signin, link := formPostLinkFixture(t)
	link.isLink = false
	signin.err = identity.ForbiddenError{}
	w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil))
	if w.Code != http.StatusForbidden || link.transactions != 1 || link.sources != 0 || link.seals != 0 || signin.sources != 1 || signin.calls != 1 {
		t.Fatal("a signin transaction was not dispatched to the signin owner", w.Code)
	}
	// Without a signin owner, a transaction that is not a link is refused.
	config.FormPostCallback.Complete = nil
	signin.sources, signin.calls = 0, 0
	w = serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil))
	if w.Code != http.StatusForbidden || link.seals != 0 || signin.sources != 0 {
		t.Fatal("a link-only callback answered a signin transaction", w.Code)
	}
}

func TestFormPostLinkCallbackRefusesWithoutSpendingTheCorrelation(t *testing.T) {
	for _, test := range []struct {
		name   string
		edit   func(*formPostLinkOwner)
		status int
		seals  int
	}{
		{"transaction lookup unavailable", func(o *formPostLinkOwner) { o.transactionErr = identity.UnavailableError{} }, http.StatusServiceUnavailable, 0},
		{"correlation refused", func(o *formPostLinkOwner) { o.sourceErr = identity.ForbiddenError{} }, http.StatusForbidden, 0},
		{"second POST refused", func(o *formPostLinkOwner) { o.sealErr = identity.ForbiddenError{} }, http.StatusForbidden, 1},
		{"result one byte over the bound", func(o *formPostLinkOwner) {
			o.sealed = oauth.EncryptedIdentityResult(strings.Repeat("A", oauth.MaxFormPostLinkResultBytes+1))
		}, http.StatusServiceUnavailable, 1},
		{"result not canonical", func(o *formPostLinkOwner) { o.sealed = "not base64url!" }, http.StatusServiceUnavailable, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, _, link := formPostLinkFixture(t)
			test.edit(link)
			w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil))
			if w.Code != test.status || link.seals != test.seals || len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Location") != "" {
				t.Fatal("refusal delivered cookies or a redirect", w.Code, w.Header())
			}
		})
	}
}

func TestFormPostLinkCallbackAdmitsTheProviderBeforeTheLinkOwner(t *testing.T) {
	config, _, link := formPostLinkFixture(t)
	r := formPostRequest(t, formPostSuccess(), nil)
	resolver, err := identityhttp.NewNetworkResolver(config.FormPostCallback.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for {
		admitted, err := config.FormPostCallback.Rate.AdmitProviderIP(t.Context(), facts, "identity.oauth.callback-form-post", config.FormPostCallback.Provider.ID)
		if err != nil || !admitted.Allowed {
			break
		}
	}
	w := serveFormPost(t, config, r)
	if w.Code != http.StatusTooManyRequests || link.transactions != 0 || link.sources != 0 || link.seals != 0 {
		t.Fatal("the link owner ran before provider/IP admission", w.Code, link.transactions)
	}
}

// formPostLinkGet is the browser's GET after the form-post 303.
func formPostLinkGet(t *testing.T, result string, mutate func(*http.Request)) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example/v1/oauth/callback", nil)
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	if result != "" {
		r.AddCookie(&http.Cookie{Name: "__Secure-identity_oauth_link_result", Value: result})
	}
	if mutate != nil {
		mutate(r)
	}
	return r
}

func serveFormPostLinkGet(t *testing.T, config oauthhttp.FeatureConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := oauthhttp.NewCallbackHandler(*config.Callback)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestFormPostLinkCompletionLinksWithTheSessionAndClearsTheResult(t *testing.T) {
	config, _, link := formPostLinkFixture(t)
	link.result = linkedResult(t)
	w := serveFormPostLinkGet(t, config, formPostLinkGet(t, string(sealedLinkResult), nil))
	set, cleared, others := linkResultCookie(w)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://app.example/complete" || set != "" || !cleared || others != 0 {
		t.Fatal("the sealed link was not completed with only the result cookie cleared", w.Code, w.Header())
	}
	if w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("link completion is cacheable or leaks its referrer")
	}
	got := link.complete
	if link.completes != 1 || got.Result != sealedLinkResult || got.Session.Token() != strings.Repeat("A", 43) || got.Provider != "configured" || got.TenantID != "tenant" || got.Origin != "https://app.example" || got.Network != "192.0.2.1" {
		t.Fatal("completion lost the sealed result, session or request scope")
	}
}

func TestFormPostLinkCompletionClearsTheResultOnEveryRefusal(t *testing.T) {
	for _, test := range []struct {
		name      string
		result    string
		mutate    func(*http.Request)
		err       error
		status    int
		completes int
	}{
		{"native refusal", string(sealedLinkResult), nil, identity.ForbiddenError{}, http.StatusForbidden, 1},
		{"native outage", string(sealedLinkResult), nil, identity.UnavailableError{}, http.StatusServiceUnavailable, 1},
		{"no result cookie", "", nil, nil, http.StatusForbidden, 0},
		{"query present", string(sealedLinkResult), func(r *http.Request) { r.URL.RawQuery = "state=x"; r.RequestURI = r.URL.RequestURI() }, nil, http.StatusBadRequest, 0},
		{"no session", string(sealedLinkResult), func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Secure-identity_oauth_link_result", Value: string(sealedLinkResult)})
		}, nil, http.StatusBadRequest, 0},
		{"idempotency key", string(sealedLinkResult), func(r *http.Request) { r.Header.Set("Idempotency-Key", "k") }, nil, http.StatusBadRequest, 0},
		{"cross origin", string(sealedLinkResult), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, nil, http.StatusForbidden, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, _, link := formPostLinkFixture(t)
			link.completeErr = test.err
			w := serveFormPostLinkGet(t, config, formPostLinkGet(t, test.result, test.mutate))
			set, cleared, others := linkResultCookie(w)
			if w.Code != test.status || link.completes != test.completes || set != "" || !cleared || others != 0 || w.Header().Get("Location") != "" || w.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatal("refusal did not clear only the result cookie", w.Code, w.Header())
			}
		})
	}
}

func TestFormPostLinkCompositionIsComplete(t *testing.T) {
	config, _, _ := formPostLinkFixture(t)
	feature, err := oauthhttp.NewFeature(config)
	if err != nil {
		t.Fatal("complete form_post link composition refused", err)
	}
	var wires []string
	for _, op := range feature.Operations() {
		wires = append(wires, op.Record.OperationID+" "+string(op.Wire.Definition))
	}
	all := strings.Join(wires, "\n")
	if len(wires) != 4 || !strings.Contains(all, "__Secure-identity_oauth_link_result") || !strings.Contains(all, "Form_post explicit-self linking callback") || !strings.Contains(all, "frontchannel correlation cookie for this link transaction") {
		t.Fatal("form_post link routes or wire are incomplete", len(wires))
	}
	for name, edit := range map[string]func(*oauthhttp.FeatureConfig){
		"no form-post link owner": func(c *oauthhttp.FeatureConfig) { c.FormPostCallback.Link = nil },
		"no link callback":        func(c *oauthhttp.FeatureConfig) { c.Callback = nil },
		"no link start":           func(c *oauthhttp.FeatureConfig) { c.LinkStart = nil },
		"another link owner": func(c *oauthhttp.FeatureConfig) {
			other := *c.Callback
			other.FormPostLink = &formPostLinkOwner{}
			c.Callback = &other
		},
		"another session cookie": func(c *oauthhttp.FeatureConfig) {
			cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-other_session", SameSite: http.SameSiteLaxMode})
			other := *c.Callback
			other.Cookie = cookie
			c.Callback = &other
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := formPostLinkFixture(t)
			edit(&c)
			if _, err := oauthhttp.NewFeature(c); err == nil {
				t.Fatal("incomplete form_post link composition accepted")
			}
		})
	}
}

func TestFormPostLinkRoutesRefuseMismatchedConfiguration(t *testing.T) {
	config, _, link := formPostLinkFixture(t)
	start := *config.LinkStart
	start.FormPostLink = link
	if _, err := oauthhttp.NewLinkStartHandler(start); err == nil {
		t.Fatal("link-start accepted a completion owner")
	}
	start.FormPostLink = nil
	start.LinkTokenMode = true
	if _, err := oauthhttp.NewLinkStartHandler(start); err == nil {
		t.Fatal("form_post link-start accepted token mode")
	}
	back := *config.Callback
	back.FormPostLink = nil
	if _, err := oauthhttp.NewCallbackHandler(back); err == nil {
		t.Fatal("form_post callback accepted without its link owner")
	}
	back.FormPostLink, back.Callback = link, &callbackProbe{}
	if _, err := oauthhttp.NewCallbackHandler(back); err == nil {
		t.Fatal("form_post callback accepted a query link owner")
	}
	query, _, _, _, _, _ := sharedCallbackFixture(t, "identity.account.link-start")
	query.FormPostLink = link
	if _, err := oauthhttp.NewCallbackHandler(query); err == nil {
		t.Fatal("a query callback accepted a form_post link owner")
	}
}

func TestFormPostLinkCallbackDeliversAResultAtTheBound(t *testing.T) {
	config, _, link := formPostLinkFixture(t)
	link.sealed = oauth.EncryptedIdentityResult(strings.Repeat("A", oauth.MaxFormPostLinkResultBytes))
	w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil))
	set, _, _ := linkResultCookie(w)
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(set, "__Secure-identity_oauth_link_result="+string(link.sealed)+";") {
		t.Fatal("a result at the bound was not delivered", w.Code)
	}
}
