package oauthhttp_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
	"github.com/faustbrian/go-identity/session"
)

func TestW3COneTapCallbackRefusesEachInvalidCompositionClause(t *testing.T) {
	base, _, _, _, _ := oneTapCallbackHTTPFixture(t)
	if _, err := oauthhttp.NewOneTapCallbackFeature(base); err != nil {
		t.Fatal("valid composition refused", err)
	}
	policy := func(t *testing.T, name string, site http.SameSite) session.CookiePolicy {
		p, err := session.NewCookiePolicy(session.CookieConfig{Name: name, SameSite: site})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, alter := range map[string]func(*testing.T, *oauthhttp.OneTapCallbackConfig){
		"no clock":                 func(_ *testing.T, c *oauthhttp.OneTapCallbackConfig) { c.Now = nil },
		"no session cookie policy": func(_ *testing.T, c *oauthhttp.OneTapCallbackConfig) { c.Cookie = session.CookiePolicy{} },
		"foreign flow cookie name": func(t *testing.T, c *oauthhttp.OneTapCallbackConfig) {
			c.FlowCookie = policy(t, "__Host-other_flow", http.SameSiteLaxMode)
		},
		"strict device cookie": func(t *testing.T, c *oauthhttp.OneTapCallbackConfig) {
			c.Device.Cookie = policy(t, "__Host-identity_device", http.SameSiteStrictMode)
		},
		"no csrf cookie policy": func(_ *testing.T, c *oauthhttp.OneTapCallbackConfig) { c.CSRFCookie = session.CSRFCookiePolicy{} },
		"csrf cookie names session": func(t *testing.T, c *oauthhttp.OneTapCallbackConfig) {
			c.CSRFCookie, _ = session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
		},
		"device without keys":        func(_ *testing.T, c *oauthhttp.OneTapCallbackConfig) { c.Device.Keys = nil },
		"network without hops":       func(_ *testing.T, c *oauthhttp.OneTapCallbackConfig) { c.Network.MaximumForwardedHops = 0 },
		"origin with a default port": func(_ *testing.T, c *oauthhttp.OneTapCallbackConfig) { c.Origin = "https://app.example:443" },
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			alter(t, &c)
			if h, err := oauthhttp.NewOneTapCallbackHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid composition enabled", err)
			}
			if f, err := oauthhttp.NewOneTapCallbackFeature(c); len(f.Operations()) != 0 || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid feature enabled", err)
			}
		})
	}
}

func TestW3COneTapCallbackRefusesMalformedFlowInput(t *testing.T) {
	for name, alter := range map[string]func(*http.Request) *http.Request{
		"flow cookie is not a token": func(r *http.Request) *http.Request {
			r.Header.Set("Cookie", strings.Replace(r.Header.Get("Cookie"), "__Host-identity_flow="+strings.Repeat("A", 43), "__Host-identity_flow=AAAA", 1))
			return r
		},
		"flowId outside the alphabet": func(r *http.Request) *http.Request {
			body := strings.Replace(oneTapCallbackHTTPBody, "AQEBAQEBAQEBAQEBAQEBAQ", strings.Repeat("!", 22), 1)
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
			return r
		},
	} {
		t.Run(name, func(t *testing.T) {
			//glippy:ignore resource-not-closed -- borrowed backend is closed by signinStartFixture's registered cleanup
			c, p, rate, r, _ := oneTapCallbackHTTPFixture(t)
			w := oneTapCallbackHTTPServe(t, c, alter(r))
			w3cRequireError(t, w, http.StatusBadRequest, "invalid_request")
			if p.calls != 0 || len(rate.requests) != 0 {
				t.Fatal("malformed flow input reached admission")
			}
		})
	}
}

func TestW3COneTapCallbackRefusesADeviceThatExpiresBeforeHandling(t *testing.T) {
	c, p, _, r, device := oneTapCallbackHTTPFixture(t)
	now := c.Now()
	c.Now = func() time.Time { return now }
	h, err := oauthhttp.NewOneTapCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	h = w3cMiddleware(t, h, identityhttp.MiddlewareBeforeHandler, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			now = device.ExpiresAt()
			next.ServeHTTP(w, r)
		})
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	w3cRequireError(t, w, http.StatusServiceUnavailable, "unavailable")
	if p.calls != 0 {
		t.Fatal("expired device reached native completion")
	}
}

func TestW3COneTapCallbackMapsNativeOneTapKinds(t *testing.T) {
	for _, want := range []struct {
		kind   onetap.ErrorKind
		status int
		code   string
	}{
		{onetap.InvalidInput, http.StatusBadRequest, "invalid_request"},
		{onetap.Denied, http.StatusForbidden, "denied"},
		{onetap.Unavailable, http.StatusServiceUnavailable, "unavailable"},
	} {
		kind := want.kind
		t.Run(string(kind), func(t *testing.T) {
			c, p, _, r, _ := oneTapCallbackHTTPFixture(t)
			p.err = w3cOneTapFailure(t, kind)
			w := oneTapCallbackHTTPServe(t, c, r)
			w3cRequireError(t, w, want.status, want.code)
			if p.calls != 1 {
				t.Fatal("native completion was not the refusing owner")
			}
		})
	}
}

// Each row breaks one delivery clause of an otherwise deliverable committed
// result; the commit fence then answers 503 and sets no cookie.
func TestW3COneTapCallbackWithholdsEachUndeliverableResultClause(t *testing.T) {
	for _, mode := range []string{"control", "stale proof", "no csrf state", "foreign stored cookie", "bearer already revealed", "synchronizer already revealed"} {
		t.Run(mode, func(t *testing.T) {
			c, p, _, r, _ := oneTapCallbackHTTPFixture(t)
			p.result, p.err = oneTapCallbackHTTPResult(t, c, session.PersistentSession), nil
			now := c.Now().Add(10 * time.Second)
			switch mode {
			case "stale proof":
				now = c.Now().Add(2 * time.Minute)
				p.result.Session.DeliveryValidUntil = now.Add(time.Minute)
			case "no csrf state":
				spec, err := p.result.Session.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				if p.result.Session.Session, err = session.NewSession(spec); err != nil {
					t.Fatal(err)
				}
			case "foreign stored cookie":
				p.result.Session.Cookie.Domain = "app.example"
			case "bearer already revealed":
				if _, err := p.result.Session.Token.Reveal(); err != nil {
					t.Fatal(err)
				}
			case "synchronizer already revealed":
				if _, err := p.result.CSRF.Reveal(); err != nil {
					t.Fatal(err)
				}
			}
			c.Now = func() time.Time { return now }
			w := oneTapCallbackHTTPServe(t, c, r)
			if mode == "control" {
				if w.Code != http.StatusOK || len(w.Result().Cookies()) != 2 {
					t.Fatal("deliverable control result withheld", w.Code)
				}
				return
			}
			w3cRequireError(t, w, http.StatusServiceUnavailable, "unavailable")
			if p.calls != 1 || strings.Contains(w.Body.String(), "signed_in") {
				t.Fatal("undeliverable result fabricated success")
			}
		})
	}
}

func TestW3COneTapCallbackRefusesInvalidOperationMiddleware(t *testing.T) {
	c, _, _, _, _ := oneTapCallbackHTTPFixture(t)
	h, err := oauthhttp.NewOneTapCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/reference", Middleware: identityhttp.Middleware{Name: "w3c", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1}}})
	if bound != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("middleware without a handler was bound", err)
	}
}

// Middleware that writes before the operation commits an unowned 200, which
// the commit fence turns into 503 without cookies; native work never starts.
func TestW3COneTapCallbackEarlyMiddlewareWrites(t *testing.T) {
	for _, mode := range []string{"body", "lost body", "copy after refusal status"} {
		t.Run(mode, func(t *testing.T) {
			c, p, _, r, _ := oneTapCallbackHTTPFixture(t)
			h, err := oauthhttp.NewOneTapCallbackHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			var written error
			var copied int64
			h = w3cMiddleware(t, h, identityhttp.MiddlewareBeforeAuth, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if mode == "copy after refusal status" {
						w.WriteHeader(http.StatusTeapot)
						copied, written = w.(io.ReaderFrom).ReadFrom(strings.NewReader("middleware"))
					} else {
						_, written = w.Write([]byte("middleware"))
					}
					next.ServeHTTP(w, r)
				})
			})
			switch mode {
			case "body":
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				w3cRequireError(t, w, http.StatusServiceUnavailable, "unavailable")
			case "lost body":
				w := &w3cFailingWriter{header: make(http.Header)}
				h.ServeHTTP(w, r)
				if w.status != http.StatusServiceUnavailable || w.writes != 1 || !errors.Is(written, io.ErrClosedPipe) || w.header.Get("Set-Cookie") != "" {
					t.Fatal("lost refusal write was not reported", w.status, written)
				}
			case "copy after refusal status":
				w := w3cReaderFromRecorder{httptest.NewRecorder()}
				h.ServeHTTP(w, r)
				if written != nil || copied != int64(len("middleware")) || w.Code != http.StatusTeapot || w.Body.String() != "middleware" || w.Header().Get("Set-Cookie") != "" {
					t.Fatal("non-delivery copy changed", w.Code, w.Body.String(), written)
				}
			}
			if p.calls != 0 {
				t.Fatal("early middleware write still reached native completion")
			}
		})
	}
}
