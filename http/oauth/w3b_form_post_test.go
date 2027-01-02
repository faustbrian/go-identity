package oauthhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/deliverytest"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// w3bForeignFormPost attributes every form_post transaction to another
// provider.
type w3bForeignFormPost struct{ *formPostOwner }

func (o w3bForeignFormPost) FormPostCallbackRateSource(ctx context.Context, r oauth.FormPostCallbackRequest) (oauth.CallbackRateContext, error) {
	out, err := o.formPostOwner.FormPostCallbackRateSource(ctx, r)
	out.ProviderID = "other"
	return out, err
}

func w3bNoLocationOrSession(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Header().Get("Location") != "" {
		t.Fatal("a refusal redirected", w.Header().Get("Location"))
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Value != "" {
			t.Fatal("a refusal set a cookie", cookie.Name)
		}
	}
}

// Each refused form_post budget stage, attribution and delivery is answered
// exactly and delivers nothing.
func TestW3bFormPostCallbackRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		plan    []string
		edit    func(*testing.T, *oauthhttp.FeatureConfig, *formPostOwner, oauthhttp.Config)
		status  int
		code    string
		retry   string
		sources int
		calls   int
	}{
		"IP unavailable": {plan: []string{"fail"}, status: http.StatusServiceUnavailable, code: "unavailable"},
		"foreign provider": {edit: func(_ *testing.T, f *oauthhttp.FeatureConfig, o *formPostOwner, _ oauthhttp.Config) {
			f.FormPostCallback.Complete = w3bForeignFormPost{o}
		}, status: http.StatusForbidden, code: "denied", sources: 1},
		"transaction limited": {plan: []string{"allow", "reject"}, status: http.StatusTooManyRequests, code: "rate_limited", retry: "60", sources: 1},
		"invalid MFA challenge": {edit: func(t *testing.T, f *oauthhttp.FeatureConfig, o *formPostOwner, _ oauthhttp.Config) {
			f.FormPostCallback.MFAHandoff = true
			challenge, _ := signinTokenMFAChallenge(t, f.FormPostCallback.Now(), f.FormPostCallback.CallbackAllowlist[0], true)
			challenge.Methods = nil
			o.result = oauth.SigninCallbackResult{MFA: &challenge}
		}, status: http.StatusServiceUnavailable, code: "unavailable", sources: 1, calls: 1},
		"redirect not allowlisted": {edit: func(t *testing.T, f *oauthhttp.FeatureConfig, o *formPostOwner, callback oauthhttp.Config) {
			o.result, _, _ = signinDeliveryResult(t, callback, session.BrowserSession)
			f.FormPostCallback.CallbackAllowlist = []string{"https://app.example/failed"}
		}, status: http.StatusServiceUnavailable, code: "unavailable", sources: 1, calls: 1},
	} {
		t.Run(name, func(t *testing.T) {
			config, owner, callback := formPostFixture(t)
			config.FormPostCallback.Rate, _ = w3bAuthRate(t, config.FormPostCallback.Now, tc.plan...)
			if tc.edit != nil {
				tc.edit(t, &config, owner, callback)
			}
			w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil))
			w3bRequireRefusal(t, w, tc.status, tc.code, tc.retry)
			w3bNoLocationOrSession(t, w)
			if owner.sources != tc.sources || owner.calls != tc.calls {
				t.Fatal("the refusal reached the owner out of order", owner.sources, owner.calls)
			}
		})
	}
	// Positive control: the same delivered result is redirected.
	config, owner, callback := formPostFixture(t)
	owner.result, _, _ = signinDeliveryResult(t, callback, session.BrowserSession)
	config.FormPostCallback.Rate, _ = w3bAuthRate(t, config.FormPostCallback.Now)
	if w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil)); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://app.example/complete" {
		t.Fatal("the control delivery was refused", w.Code, w.Body.String())
	}
}

// Middleware that commits early ends both form_post routes before any
// native signin or link completion.
func TestW3bFormPostRoutesStopAfterAnEarlyCommit(t *testing.T) {
	config, owner, callback := formPostFixture(t)
	owner.result, _, _ = signinDeliveryResult(t, callback, session.BrowserSession)
	h, err := oauthhttp.NewFormPostCallbackHandler(*config.FormPostCallback)
	if err != nil {
		t.Fatal(err)
	}
	h, err = identityhttp.WithOperationMiddleware(h, deliverytest.EarlyWrite("identity/oauth", deliverytest.Flush))
	if err != nil {
		t.Fatal(err)
	}
	w := deliverytest.NewRecorder()
	h.ServeHTTP(w, formPostRequest(t, formPostSuccess(), nil))
	if owner.calls != 0 || w.Header().Get("Location") != "" {
		t.Fatal("an early-committed form_post completed a signin", owner.calls, w.Header())
	}
	linkConfig, _, link := formPostLinkFixture(t)
	link.result = linkedResult(t)
	h, err = oauthhttp.NewCallbackHandler(*linkConfig.Callback)
	if err != nil {
		t.Fatal(err)
	}
	h, err = identityhttp.WithOperationMiddleware(h, deliverytest.EarlyWrite("identity/oauth", deliverytest.Flush))
	if err != nil {
		t.Fatal(err)
	}
	w = deliverytest.NewRecorder()
	h.ServeHTTP(w, formPostLinkGet(t, string(sealedLinkResult), nil))
	if link.completes != 0 || w.Header().Get("Location") != "" {
		t.Fatal("an early-committed link callback completed a link", link.completes, w.Header())
	}
}

// A non-canonical origin is refused by the form_post link callback.
func TestW3bFormPostLinkCallbackRefusesANonCanonicalOrigin(t *testing.T) {
	config, _, _ := formPostLinkFixture(t)
	back := *config.Callback
	back.Origin = "https://App.example"
	back.Provider.RedirectURI = "https://App.example/v1/oauth/callback/form-post"
	back.CallbackAllowlist = []string{"https://App.example/complete"}
	if _, err := oauthhttp.NewCallbackHandler(back); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a non-canonical origin was admitted", err)
	}
}

// Each refused link completion clause and budget is answered exactly and
// clears the result cookie without completing.
func TestW3bFormPostLinkCompletionRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate    func(*http.Request)
		plan      []string
		result    *oauth.CallbackResult
		status    int
		code      string
		retry     string
		completes int
	}{
		"foreign host": {mutate: func(r *http.Request) { r.Host = "other.example" }, status: http.StatusForbidden, code: "denied"},
		"unparsable session": {mutate: func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 42)})
			r.AddCookie(&http.Cookie{Name: "__Secure-identity_oauth_link_result", Value: string(sealedLinkResult)})
		}, status: http.StatusBadRequest, code: "invalid_request"},
		"IP limited":      {plan: []string{"reject"}, status: http.StatusTooManyRequests, code: "rate_limited", retry: "20"},
		"IP unavailable":  {plan: []string{"fail"}, status: http.StatusServiceUnavailable, code: "unavailable"},
		"unlinked result": {result: &oauth.CallbackResult{}, status: http.StatusServiceUnavailable, code: "unavailable", completes: 1},
	} {
		t.Run(name, func(t *testing.T) {
			config, _, link := formPostLinkFixture(t)
			link.result = linkedResult(t)
			if tc.result != nil {
				link.result = *tc.result
			}
			config.Callback.Rate, _ = w3bAuthRate(t, config.Callback.Now, tc.plan...)
			w := serveFormPostLinkGet(t, config, formPostLinkGet(t, string(sealedLinkResult), tc.mutate))
			w3bRequireRefusal(t, w, tc.status, tc.code, tc.retry)
			set, cleared, others := linkResultCookie(w)
			if link.completes != tc.completes || set != "" || !cleared || others != 0 || w.Header().Get("Location") != "" {
				t.Fatal("the refusal completed or kept the result", link.completes, w.Header())
			}
		})
	}
}
