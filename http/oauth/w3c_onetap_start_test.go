package oauthhttp_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
)

// Each row changes exactly one configuration clause of an otherwise valid
// composition; the untouched fixture is the positive control.
func TestW3COneTapStartRefusesEachInvalidCompositionClause(t *testing.T) {
	base, _, _, _, _ := oneTapStartFixture(t)
	if h, err := oauthhttp.NewOneTapStartHandler(base); err != nil || h == nil {
		t.Fatal("valid composition refused", err)
	}
	if _, err := oauthhttp.NewOneTapStartFeature(base); err != nil {
		t.Fatal("valid feature refused", err)
	}
	for name, alter := range map[string]func(*oauthhttp.OneTapStartConfig){
		"provider with a space":      func(c *oauthhttp.OneTapStartConfig) { c.ProviderID = "goo gle" },
		"client with a control":      func(c *oauthhttp.OneTapStartConfig) { c.ClientID = "client\x7f" },
		"device without keys":        func(c *oauthhttp.OneTapStartConfig) { c.Device.Keys = nil },
		"network without hops":       func(c *oauthhttp.OneTapStartConfig) { c.Network.MaximumForwardedHops = 0 },
		"origin with a default port": func(c *oauthhttp.OneTapStartConfig) { c.Origin = "https://app.example:443" },
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			alter(&c)
			if h, err := oauthhttp.NewOneTapStartHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid composition enabled", err)
			}
			if f, err := oauthhttp.NewOneTapStartFeature(c); len(f.Operations()) != 0 || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid feature enabled", err)
			}
		})
	}
}

func TestW3COneTapStartMapsNativeRefusals(t *testing.T) {
	for name, row := range map[string]struct {
		err    func(*testing.T) error
		status int
		code   string
	}{
		"conflict":            {func(*testing.T) error { return identity.ConflictError{} }, http.StatusConflict, "conflict"},
		"one tap invalid":     {func(t *testing.T) error { return w3cOneTapFailure(t, onetap.InvalidInput) }, http.StatusBadRequest, "invalid_request"},
		"one tap denied":      {func(t *testing.T) error { return w3cOneTapFailure(t, onetap.Denied) }, http.StatusForbidden, "denied"},
		"one tap unavailable": {func(t *testing.T) error { return w3cOneTapFailure(t, onetap.Unavailable) }, http.StatusServiceUnavailable, "unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			c, p, _, cookie, _ := oneTapStartFixture(t)
			p.err = row.err(t)
			w := serveOneTapStart(t, c, oneTapStartRequest(oneTapPromptBody, cookie))
			w3cRequireError(t, w, row.status, row.code)
			if p.calls != 1 {
				t.Fatal("native start was not the refusing owner")
			}
		})
	}
}

func TestW3COneTapStartRefusesEachMalformedModeClause(t *testing.T) {
	c, p, _, cookie, _ := oneTapStartFixture(t)
	if w := serveOneTapStart(t, c, oneTapStartRequest(oneTapButtonBody, cookie)); w.Code != http.StatusOK {
		t.Fatal("valid button refused", w.Code)
	}
	p.calls = 0
	for name, body := range map[string]string{
		"remember is not a boolean": `{"prompt":{"context":"signin","cancelOnTapOutside":true},"remember":"yes"}`,
		"button with two fields":    `{"button":{"theme":"outline","size":"large"}}`,
		"button without type":       `{"button":{"shape":"standard","theme":"outline","size":"large"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			w := serveOneTapStart(t, c, oneTapStartRequest(body, cookie))
			w3cRequireError(t, w, http.StatusBadRequest, "invalid_request")
			if p.calls != 0 {
				t.Fatal("malformed mode reached native start")
			}
		})
	}
}

func TestW3COneTapStartWithholdsANonceOutsideTheAlphabet(t *testing.T) {
	c, p, _, cookie, _ := oneTapStartFixture(t)
	p.result.Nonce = strings.Repeat("!", 43)
	w := serveOneTapStart(t, c, oneTapStartRequest(oneTapPromptBody, cookie))
	w3cRequireError(t, w, http.StatusServiceUnavailable, "unavailable")
	if p.calls != 1 || strings.Contains(w.Body.String(), "nonce") {
		t.Fatal("malformed native nonce was projected")
	}
}

func TestW3COneTapStartRefusesInvalidOperationMiddleware(t *testing.T) {
	c, _, _, _, _ := oneTapStartFixture(t)
	h, err := oauthhttp.NewOneTapStartHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/reference", Middleware: identityhttp.Middleware{Name: "w3c", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1}}})
	if bound != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("middleware without a handler was bound", err)
	}
}

// The commit-time lifetime is judged on a second clock read, after the
// projection's own freshness read; less than one whole second is refused.
func TestW3COneTapStartRefusesASubsecondLifetimeAtCommit(t *testing.T) {
	c, p, _, cookie, _ := oneTapStartFixture(t)
	base := c.Now()
	armed, reads := false, 0
	c.Now = func() time.Time {
		if armed {
			reads++
			if reads >= 2 {
				return p.result.ExpiresAt.Add(-500 * time.Millisecond)
			}
		}
		return base
	}
	h, err := oauthhttp.NewOneTapStartHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	h = w3cMiddleware(t, h, identityhttp.MiddlewareBeforeHandler, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(&oneTapCommitWriter{ResponseWriter: w, write: func(body []byte) (int, error) {
				armed = true
				return w.Write(body)
			}}, r)
		})
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, oneTapStartRequest(oneTapPromptBody, cookie))
	w3cRequireError(t, w, http.StatusServiceUnavailable, "unavailable")
	if reads != 2 || p.calls != 1 {
		t.Fatal("commit did not re-read the clock exactly twice", reads)
	}
	if _, err := p.result.Token.Reveal(); err != nil {
		t.Fatal("refused commit consumed the native flow bearer")
	}
}

func TestW3COneTapStartReportsALostRefusalWrite(t *testing.T) {
	c, p, _, cookie, _ := oneTapStartFixture(t)
	h, err := oauthhttp.NewOneTapStartHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	var written error
	h = w3cMiddleware(t, h, identityhttp.MiddlewareBeforeHandler, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(&oneTapCommitWriter{ResponseWriter: w, write: func(body []byte) (int, error) {
				w.WriteHeader(http.StatusAccepted)
				n, err := w.Write(body)
				written = err
				return n, err
			}}, r)
		})
	})
	w := &w3cFailingWriter{header: make(http.Header)}
	h.ServeHTTP(w, oneTapStartRequest(oneTapPromptBody, cookie))
	if w.status != http.StatusServiceUnavailable || w.writes != 1 || !errors.Is(written, io.ErrClosedPipe) || w.header.Get("Set-Cookie") != "" || p.calls != 1 {
		t.Fatal("lost refusal write was not reported", w.status, w.writes, written)
	}
}

// A middleware flush before the operation commits an empty 200 owned by no
// native result; the operation then never starts.
func TestW3COneTapStartEarlyFlushCommitsNoNativeResult(t *testing.T) {
	c, p, _, cookie, _ := oneTapStartFixture(t)
	h, err := oauthhttp.NewOneTapStartHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	h = w3cMiddleware(t, h, identityhttp.MiddlewareBeforeAuth, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			next.ServeHTTP(w, r)
		})
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, oneTapStartRequest(oneTapPromptBody, cookie))
	if w.Code != http.StatusOK || w.Body.Len() != 0 || w.Header().Get("Set-Cookie") != "" || !w.Flushed || p.calls != 0 {
		t.Fatal("early flush produced a native result", w.Code, w.Body.String(), p.calls)
	}
}

func TestW3COneTapStartReadFromCustody(t *testing.T) {
	for _, mode := range []string{"early", "delivered", "unreadable", "refused"} {
		t.Run(mode, func(t *testing.T) {
			c, p, _, cookie, _ := oneTapStartFixture(t)
			h, err := oauthhttp.NewOneTapStartHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			var copied error
			if mode == "early" {
				h = w3cMiddleware(t, h, identityhttp.MiddlewareBeforeAuth, func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						_, copied = w.(io.ReaderFrom).ReadFrom(strings.NewReader("middleware"))
						next.ServeHTTP(w, r)
					})
				})
			} else {
				h = w3cMiddleware(t, h, identityhttp.MiddlewareBeforeHandler, func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						next.ServeHTTP(&oneTapCommitWriter{ResponseWriter: w, write: func(body []byte) (int, error) {
							var source io.Reader = bytes.NewReader(body)
							switch mode {
							case "unreadable":
								source = w3cErrReader{}
							case "refused":
								w.WriteHeader(http.StatusAccepted)
							}
							n, err := w.(io.ReaderFrom).ReadFrom(source)
							copied = err
							return int(n), err
						}}, r)
					})
				})
			}
			w := w3cReaderFromRecorder{httptest.NewRecorder()}
			h.ServeHTTP(w, oneTapStartRequest(oneTapPromptBody, cookie))
			switch mode {
			case "early":
				if copied != nil || w.Code != http.StatusOK || w.Body.String() != "middleware" || w.Header().Get("Set-Cookie") != "" || p.calls != 0 {
					t.Fatal("early copy produced a native result", w.Code, w.Body.String())
				}
			case "delivered":
				if copied != nil || w.Code != http.StatusOK || len(w.Result().Cookies()) != 1 || !strings.Contains(w.Body.String(), `"nonce"`) || p.calls != 1 {
					t.Fatal("exact copied projection was not delivered", w.Code, w.Body.String())
				}
			case "unreadable", "refused":
				w3cRequireError(t, w.ResponseRecorder, http.StatusServiceUnavailable, "unavailable")
				if p.calls != 1 || (mode == "refused" && !errors.Is(copied, identityhttp.ErrUnavailable)) {
					t.Fatal("refused copy was not reported", copied)
				}
				if _, err := p.result.Token.Reveal(); err != nil {
					t.Fatal("refused copy consumed the native flow bearer")
				}
			}
		})
	}
}

func TestW3COneTapLinkStartRefusesMalformedSessionFraming(t *testing.T) {
	for name, row := range map[string]struct {
		request func(*http.Cookie) *http.Request
		status  int
		code    string
	}{
		"duplicate session cookie": {func(device *http.Cookie) *http.Request {
			r := oneTapLinkStartRequest(device, true, oneTapLinkTestCSRF)
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("B", 43)})
			return r
		}, http.StatusBadRequest, "invalid_request"},
		"malformed synchronizer": {func(device *http.Cookie) *http.Request {
			return oneTapLinkStartRequest(device, true, "short")
		}, http.StatusForbidden, "denied"},
	} {
		t.Run(name, func(t *testing.T) {
			c, anonymous, link, device := oneTapLinkStartFixture(t)
			w := serveOneTapStart(t, c, row.request(device))
			w3cRequireError(t, w, row.status, row.code)
			if anonymous.calls != 0 || link.calls != 0 {
				t.Fatal("malformed link framing reached native start")
			}
		})
	}
	c, anonymous, link, device := oneTapLinkStartFixture(t)
	if w := serveOneTapStart(t, c, oneTapLinkStartRequest(device, true, oneTapLinkTestCSRF)); w.Code != http.StatusOK || link.calls != 1 || anonymous.calls != 1 {
		t.Fatal("well-framed link start refused", w.Code)
	}
}
