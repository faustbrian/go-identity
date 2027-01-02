package anonymoushttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
	"github.com/faustbrian/go-identity/session"
)

func TestSigninConstructorAdmitsItsExactBounds(t *testing.T) {
	for name, edit := range map[string]func(*anonymoushttp.SigninConfig){
		"shortest duration": func(c *anonymoushttp.SigninConfig) { c.MaximumDuration = time.Millisecond },
		"longest duration":  func(c *anonymoushttp.SigninConfig) { c.MaximumDuration = 30 * time.Second },
		"longest actor":     func(c *anonymoushttp.SigninConfig) { c.ActorID = identity.ActorID(strings128("a")) },
		"lowest visible":    func(c *anonymoushttp.SigninConfig) { c.ActorID = "!actor" },
		"highest visible":   func(c *anonymoushttp.SigninConfig) { c.ActorID = "~actor" },
	} {
		c, _, _ := signinFixture(t)
		edit(&c)
		if h, err := anonymoushttp.NewSigninHandler(c); err != nil || h == nil {
			t.Fatal("a signin configuration at its exact bound was refused", name, err)
		}
	}
	c, _, _ := signinFixture(t)
	other, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_other", SameSite: http.SameSiteLaxMode})
	c.FlowCookie = other
	if h, err := anonymoushttp.NewSigninHandler(c); err == nil || h != nil {
		t.Fatal("a flow cookie under another name was admitted")
	}
}

func strings128(s string) string {
	out := ""
	for len(out) < 128 {
		out += s
	}
	return out[:128]
}

func TestSigninTransportRefusesEachURLAlternativeAlone(t *testing.T) {
	for name, edit := range map[string]func(*http.Request){
		"query":       func(r *http.Request) { r.URL.RawQuery = "a=b" },
		"empty query": func(r *http.Request) { r.URL.ForceQuery = true },
		"trailer":     func(r *http.Request) { r.Trailer = http.Header{"X-Trailer": {"1"}} },
	} {
		c, owner, request := signinFixture(t)
		r := request()
		edit(r)
		// Keep the request line consistent so only this route's own check
		// can refuse the alternative.
		r.RequestURI = r.URL.RequestURI()
		got := serveSigninCoverage(t, c, r)
		if got.status != 400 || got.out.Error != "invalid_request" || got.out.CommitOutcome != "none" || got.header.Get("Allow") != "" || owner.reads != 0 || owner.calls != 0 {
			t.Fatal("a URL alternative reached signin work", name, got.status, got.out)
		}
	}
}

func TestSigninRefusesAPublicHost(t *testing.T) {
	c, owner, request := signinFixture(t)
	c.Network.PublicHosts = []string{"login.example"}
	r := request()
	r.Host = "login.example"
	got := serveSigninCoverage(t, c, r)
	if got.status != 421 || got.out.Error != "misdirected_request" || owner.reads != 0 || owner.calls != 0 {
		t.Fatal("a public host reached signin work", got.status, got.out)
	}
}

func TestSigninRefusesANullCallback(t *testing.T) {
	c, owner, request := signinFixture(t)
	got := serveSigninCoverage(t, c, replaceBody(request(), `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","callbackURL":null}`))
	if got.status != 400 || got.out.Error != "invalid_request" || owner.reads != 0 || owner.calls != 0 {
		t.Fatal("a null callback reached signin work", got.status, got.out)
	}
}

func TestSigninUnknownOutcomeNeverMapsItsError(t *testing.T) {
	c, owner, request := signinFixture(t)
	result := freshGuestResult(t, c)
	result.Outcome = identity.CommitOutcomeUnknown
	owner.result, owner.err = &result, identity.ForbiddenError{}
	got := serveSigninCoverage(t, c, request())
	if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "unknown" || got.out.SignedIn {
		t.Fatal("an unknown signin outcome answered its error's refusal", got.status, got.out)
	}
}

func TestSigninClearsTheBorrowedCaptchaToken(t *testing.T) {
	c, owner, request := signinCaptchaFixture(t)
	result := freshGuestResult(t, c)
	owner.result = &result
	var borrowed json.RawMessage
	anonymoushttp.ObserveSigninDecodedBody(t, func(body map[string]json.RawMessage) { borrowed = body["captchaToken"] })
	h, _ := signinCaptchaDocument(t, c, true)
	r := request()
	r = replaceBody(r, signinCaptchaBody(`,"captchaToken":"synthetic-provider-response"`)).WithContext(r.Context())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || len(borrowed) == 0 || owner.captchaCalls != 1 {
		t.Fatal("the CAPTCHA signin did not run", w.Code, len(borrowed))
	}
	for _, b := range borrowed {
		if b != 0 {
			t.Fatal("the decoded CAPTCHA token bytes were not cleared")
		}
	}
}
