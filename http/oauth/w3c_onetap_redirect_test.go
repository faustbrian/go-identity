package oauthhttp_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/session"
)

func TestW3COneTapRedirectCallbackRefusesEachInvalidCompositionClause(t *testing.T) {
	base, _, _, _, _ := oneTapRedirectCallbackFixture(t)
	if _, err := oauthhttp.NewOneTapRedirectCallbackFeature(base); err != nil {
		t.Fatal("valid composition refused", err)
	}
	for name, alter := range map[string]func(*testing.T, *oauthhttp.OneTapRedirectCallbackConfig){
		"no session cookie policy": func(_ *testing.T, c *oauthhttp.OneTapRedirectCallbackConfig) { c.Cookie = session.CookiePolicy{} },
		"no csrf cookie policy": func(_ *testing.T, c *oauthhttp.OneTapRedirectCallbackConfig) {
			c.CSRFCookie = session.CSRFCookiePolicy{}
		},
		"csrf cookie names session": func(t *testing.T, c *oauthhttp.OneTapRedirectCallbackConfig) {
			var err error
			if c.CSRFCookie, err = session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode}); err != nil {
				t.Fatal(err)
			}
		},
		"network without hops": func(_ *testing.T, c *oauthhttp.OneTapRedirectCallbackConfig) { c.Network.MaximumForwardedHops = 0 },
		// The frontchannel policy admits this lower-case LDH host; the host
		// normalization behind the origin guard refuses its invalid A-label.
		"origin with an invalid A-label": func(t *testing.T, c *oauthhttp.OneTapRedirectCallbackConfig) {
			c.Origin, c.CallbackURL = "https://xn--a.example", "https://xn--a.example/v1/oauth/onetap-callback"
			var err error
			if c.FrontchannelCookie, err = session.NewOneTapRedirectFrontchannelCookiePolicy(string(c.Origin), c.CallbackURL); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			alter(t, &c)
			if h, err := oauthhttp.NewOneTapRedirectCallbackHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid composition enabled", err)
			}
			if f, err := oauthhttp.NewOneTapRedirectCallbackFeature(c); len(f.Operations()) != 0 || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid feature enabled", err)
			}
		})
	}
}

func TestW3COneTapRedirectCallbackRefusesAFrontchannelValueThatIsNotAToken(t *testing.T) {
	//glippy:ignore resource-not-closed -- borrowed backend is closed by signinStartFixture's registered cleanup
	c, p, rate, r, _ := oneTapRedirectCallbackFixture(t)
	r.Header.Set("Cookie", strings.Replace(r.Header.Get("Cookie"), "__Secure-identity_frontchannel="+strings.Repeat("A", 43), "__Secure-identity_frontchannel=AAAA", 1))
	w := oneTapRedirectCallbackServe(t, c, r)
	w3cRequireError(t, w, http.StatusBadRequest, "invalid_request")
	if p.calls != 0 || len(rate.requests) != 0 {
		t.Fatal("malformed frontchannel value reached admission")
	}
}

func TestW3COneTapRedirectCallbackAnswersAKnownProviderIPLimit(t *testing.T) {
	c, p, _, _, _ := oneTapRedirectCallbackFixture(t)
	h, err := oauthhttp.NewOneTapRedirectCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 31 {
		_, _, _, r, _ := oneTapRedirectCallbackFixture(t)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if i < 30 {
			w3cRequireError(t, w, http.StatusServiceUnavailable, "unavailable")
			continue
		}
		w3cRequireError(t, w, http.StatusTooManyRequests, "rate_limited")
		if w.Header().Get("Retry-After") != "20" {
			t.Fatal("known limit lost its retry hint", w.Header().Get("Retry-After"))
		}
	}
	if p.calls != 30 {
		t.Fatal("limited callback reached native completion", p.calls)
	}
}

// A middleware commit before the handler phase leaves the handler nothing to
// own: the fence refuses the unowned success and native work never starts.
func TestW3COneTapRedirectCallbackHandlerYieldsAnEarlyCommit(t *testing.T) {
	c, p, _, r, _ := oneTapRedirectCallbackFixture(t)
	h, err := oauthhttp.NewOneTapRedirectCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	h = w3cMiddleware(t, h, identityhttp.MiddlewareBeforeHandler, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			next.ServeHTTP(w, r)
		})
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || w.Header().Get("Set-Cookie") != "" || p.calls != 0 {
		t.Fatal("early commit reached native completion", w.Code, w.Body.String(), p.calls)
	}
}

func TestW3COneTapRedirectStartRefusesEachInvalidCompositionClause(t *testing.T) {
	base, _, _, _, _ := oneTapRedirectStartFixture(t)
	if _, err := oauthhttp.NewOneTapRedirectStartFeature(base); err != nil {
		t.Fatal("valid composition refused", err)
	}
	for name, alter := range map[string]func(*oauthhttp.OneTapRedirectStartConfig){
		"foreign provider": func(c *oauthhttp.OneTapRedirectStartConfig) { c.ProviderID = "configured" },
		"upper-case origin host": func(c *oauthhttp.OneTapRedirectStartConfig) {
			c.Origin, c.CallbackURL = "https://APP.example", "https://APP.example/v1/oauth/onetap-callback"
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			alter(&c)
			if h, err := oauthhttp.NewOneTapRedirectStartHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid composition enabled", err)
			}
			if f, err := oauthhttp.NewOneTapRedirectStartFeature(c); len(f.Operations()) != 0 || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid feature enabled", err)
			}
		})
	}
}

func TestW3COneTapRedirectStartWithholdsANonUTCProjection(t *testing.T) {
	c, p, _, cookie, _ := oneTapRedirectStartFixture(t)
	zone := time.FixedZone("east", 2*60*60)
	p.result.Projection.IssuedAt = p.result.Projection.IssuedAt.In(zone)
	w := serveOneTapRedirectStart(t, c, oneTapStartRequest(oneTapButtonBody, cookie))
	w3cRequireError(t, w, http.StatusServiceUnavailable, "unavailable")
	if p.calls != 1 {
		t.Fatal("non-UTC projection was not the refusing result")
	}
}

func TestW3CAssertionOneTapCallbackRefusesAGoogleProfile(t *testing.T) {
	c, _, _ := oneTapLinkCallbackFixture(t)
	if _, err := oauthhttp.NewAssertionOneTapCallbackFeature(c); err != nil {
		t.Fatal("valid composition refused", err)
	}
	c.Provider.GoogleAccounts = true
	if h, err := oauthhttp.NewAssertionOneTapCallbackHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("Google profile enabled the generic assertion callback", err)
	}
	if f, err := oauthhttp.NewAssertionOneTapCallbackFeature(c); len(f.Operations()) != 0 || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("Google profile enabled the generic assertion feature", err)
	}
}
