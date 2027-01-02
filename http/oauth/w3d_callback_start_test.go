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
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

func TestW3DSharedCallbackConstructorRefusesANonCanonicalOrigin(t *testing.T) {
	c, _, _, _, _, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	if _, err := oauthhttp.NewCallbackHandler(c); err != nil {
		t.Fatal("the canonical fixture was refused", err)
	}
	c.Origin, c.Provider.RedirectURI = "https://app.example:443", "https://app.example:443/v1/oauth/callback"
	c.CallbackAllowlist = []string{"https://app.example:443/complete", "https://app.example:443/failed"}
	if h, err := oauthhttp.NewCallbackHandler(c); err == nil || h != nil {
		t.Fatal("a default-port origin the origin guard refuses was admitted")
	}
}

func TestW3DSharedCallbackMapsAnInvalidProofToDenied(t *testing.T) {
	c, _, _, _, r, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	owner := &signinDeliveryOwner{err: oauthFailure(t, oauth.InvalidProof)}
	c.Signin.Complete = owner
	w := serveSigninDelivery(t, c, r)
	requireRefusal(t, w, http.StatusForbidden)
	requireNoSigninCredentials(t, w)
	if owner.calls != 1 || w.Header().Get("Location") != "" {
		t.Fatal("an invalid native proof was delivered", owner.calls)
	}
}

// A tenant binding the network admits but the native link request refuses
// (it carries a space) is refused when the link request is validated, before
// attribution.
func TestW3DSharedCallbackRefusesALinkTenantTheNativeRequestRejects(t *testing.T) {
	c, _, _, _, r, _ := sharedCallbackFixture(t, "identity.account.link-start")
	c.Network.TenantHosts[0].TenantID = "tenant a"
	owner := &sharedLinkOwner{}
	c.Callback = owner
	w := serveShared(t, c, r)
	requireRefusal(t, w, http.StatusBadRequest)
	if owner.sources != 0 || owner.callbacks != 0 {
		t.Fatal("an invalid link request reached attribution")
	}
}

func TestW3DSharedCallbackDeviceExpiryBeforeCompletion(t *testing.T) {
	c, _, signin, _, r, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	// Authenticate resolves the device at the first read; Handle reads again.
	var calls *int
	c.Now, calls = w3dSteppedClock(c.Now(), 2, c.Now().Add(2*time.Hour))
	w := serveShared(t, c, r)
	requireRefusal(t, w, http.StatusServiceUnavailable)
	requireNoSigninCredentials(t, w)
	if signin.sources != 1 || signin.callbacks != 0 || *calls != 2 {
		t.Fatal("an expired device reached signin completion", *calls)
	}
}

func TestW3DSharedCallbackRefusesAnExpiredMFAHandoff(t *testing.T) {
	c, _, _, _, r, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	c.Signin.MFAHandoff = true
	challenge, wire := signinTokenMFAChallenge(t, c.Now().Add(-2*time.Minute), "https://app.example/complete", true)
	owner := &signinDeliveryOwner{result: oauth.SigninCallbackResult{MFA: &challenge}}
	c.Signin.Complete = owner
	w := serveSigninDelivery(t, c, r)
	requireRefusal(t, w, http.StatusServiceUnavailable)
	if w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), wire) || owner.calls != 1 {
		t.Fatal("an expired MFA challenge was handed over")
	}
}

func TestW3DSharedCallbackWithholdsUndeliverableCredentials(t *testing.T) {
	for _, name := range []string{"replay carrying credentials", "foreign cookie", "spent session token"} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _, r, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
			result, _, _ := signinDeliveryResult(t, c, session.PersistentSession)
			switch name {
			case "replay carrying credentials":
				result.Session.Replayed = true
			case "foreign cookie":
				result.Session.Cookie.Name = "__Host-other"
			case "spent session token":
				if _, err := result.Session.Token.Reveal(); err != nil {
					t.Fatal(err)
				}
			}
			owner := &signinDeliveryOwner{result: result}
			c.Signin.Complete = owner
			w := serveSigninDelivery(t, c, r)
			requireRefusal(t, w, http.StatusServiceUnavailable)
			requireNoSigninCredentials(t, w)
			if owner.calls != 1 || w.Header().Get("Location") != "" {
				t.Fatal("undeliverable credentials were delivered", owner.calls)
			}
		})
	}
}

func TestW3DSharedCallbackRefusesInvalidRebinding(t *testing.T) {
	c, _, _, _, _, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	h, err := oauthhttp.NewCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	rebinder, ok := h.(interface {
		WithOperationMiddleware([]identityhttp.MiddlewareDescriptor) (http.Handler, error)
	})
	if !ok {
		t.Fatal("the callback handler cannot rebind middleware")
	}
	if bound, err := rebinder.WithOperationMiddleware([]identityhttp.MiddlewareDescriptor{{}}); err == nil || bound != nil {
		t.Fatal("an invalid middleware descriptor was bound")
	}
}

// A middleware that writes a body before any header commits the response
// itself; the handler then creates no session and delivers nothing.
func TestW3DSharedCallbackBodyBeforeHeaderCommitsWithoutDelivery(t *testing.T) {
	c, _, signin, _, r, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	owner := &signinDeliveryOwner{}
	owner.result, _, _ = signinDeliveryResult(t, c, session.PersistentSession)
	c.Signin.Complete = owner
	h, err := oauthhttp.NewCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	h, err = identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/reference", Middleware: identityhttp.Middleware{Name: "body-first", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("middleware-owned"))
			next.ServeHTTP(w, r)
		})
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	requireNoSigninCredentials(t, w)
	if w.Code != http.StatusOK || w.Body.String() != "middleware-owned" || w.Header().Get("Location") != "" || owner.calls != 0 || signin.callbacks != 0 {
		t.Fatal("a middleware-committed response delivered signin state", w.Code, w.Body.String(), owner.calls)
	}
}

func TestW3DSigninStartConstructorRefusals(t *testing.T) {
	for name, edit := range map[string]func(*oauthhttp.SigninStartConfig){
		"device codec": func(c *oauthhttp.SigninStartConfig) { c.Device.Keys = nil },
		"network":      func(c *oauthhttp.SigninStartConfig) { c.Network = identityhttp.NetworkConfig{} },
		"non-canonical origin": func(c *oauthhttp.SigninStartConfig) {
			c.Origin, c.Provider.RedirectURI = "https://app.example:443", "https://app.example:443/v1/oauth/callback"
		},
	} {
		t.Run(name, func(t *testing.T) {
			//glippy:ignore resource-not-closed -- borrowed backend is closed by signinStartFixture's registered cleanup
			c, probe, backend, _, _ := signinStartFixture(t)
			if _, err := oauthhttp.NewSigninStartHandler(c); err != nil {
				t.Fatal("the canonical fixture was refused", err)
			}
			edit(&c)
			if h, err := oauthhttp.NewSigninStartHandler(c); err == nil || h != nil {
				t.Fatal("an invalid composition was admitted")
			}
			if probe.calls != 0 || len(backend.requests) != 0 {
				t.Fatal("construction performed admission or native work")
			}
		})
	}
}

func TestW3DSigninStartMapsNativeKinds(t *testing.T) {
	for name, tc := range map[string]struct {
		kind   oauth.ErrorKind
		status int
	}{
		"invalid input": {oauth.InvalidInput, http.StatusBadRequest},
		"invalid proof": {oauth.InvalidProof, http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			c, probe, _, cookie, _ := signinStartFixture(t)
			probe.err = oauthFailure(t, tc.kind)
			w := serveSigninStart(t, c, signinStartRequest(signinStartBody, cookie))
			requireRefusal(t, w, tc.status)
			if probe.calls != 1 || len(w.Result().Cookies()) != 0 {
				t.Fatal("the native refusal was not projected once", probe.calls)
			}
		})
	}
}

func TestW3DSigninStartDecodeRefusalsIsolateTheirClause(t *testing.T) {
	seven := strings.TrimSuffix(signinStartBody, "}") + `,"remember":true}`
	eight := strings.TrimSuffix(seven, "}") + `,"extra":true}`
	failure := strings.Replace(signinStartBody, `"errorCallback":"https://app.example/failed"`, `"errorCallback":"https://evil.example/failed"`, 1)
	for name, tc := range map[string]struct {
		body   string
		flow   string
		status int
	}{
		"seven members":          {seven, "", http.StatusOK},
		"eight members":          {eight, "", http.StatusBadRequest},
		"foreign error callback": {failure, "", http.StatusBadRequest},
		"noncanonical flow":      {signinStartBody, "short", http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			//glippy:ignore resource-not-closed -- borrowed backend is closed by signinStartFixture's registered cleanup
			c, probe, backend, cookie, _ := signinStartFixture(t)
			r := signinStartRequest(tc.body, cookie)
			if tc.flow != "" {
				replaceCookie(r, "__Host-identity_flow", tc.flow)
			}
			w := serveSigninStart(t, c, r)
			if tc.status == http.StatusOK {
				if w.Code != http.StatusOK || probe.calls != 1 {
					t.Fatal("the positive control was refused", w.Code, w.Body.String())
				}
				return
			}
			requireRefusal(t, w, tc.status)
			if probe.calls != 0 || len(backend.requests) != 0 {
				t.Fatal("a refused body reached rate admission or native start")
			}
		})
	}
}

func TestW3DFormPostStartCorrelationLifetime(t *testing.T) {
	t.Run("capped at five minutes", func(t *testing.T) {
		c, p, cookie := formPostStartFixture(t)
		p.result.ExpiresAt = c.Now().Add(10 * time.Minute)
		w := serveSigninStart(t, c, signinStartRequest(signinStartBody, cookie))
		cookies := w.Result().Cookies()
		if w.Code != http.StatusOK || len(cookies) != 1 || cookies[0].MaxAge != 300 {
			t.Fatal("the correlation outlived five minutes", w.Code, cookies)
		}
	})
	t.Run("expired before the cookie", func(t *testing.T) {
		c, p, cookie := formPostStartFixture(t)
		// Decode, Admit, the handler's two checks, then the cookie's read.
		c.Now, _ = w3dSteppedClock(c.Now(), 5, p.result.ExpiresAt)
		w := serveSigninStart(t, c, signinStartRequest(signinStartBody, cookie))
		requireRefusal(t, w, http.StatusServiceUnavailable)
		if len(w.Result().Cookies()) != 0 || p.calls != 1 || strings.Contains(w.Body.String(), "transactionID") {
			t.Fatal("an expired transaction delivered its correlation", w.Code)
		}
	})
}

// w3dBodylessBoundary expires the delivery at the 303 and swallows the
// handler's redirect body, so the refused response has rendered nothing yet.
type w3dBodylessBoundary struct {
	http.ResponseWriter
	before func()
}

func (w w3dBodylessBoundary) WriteHeader(status int) {
	if status == http.StatusSeeOther {
		w.before()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w w3dBodylessBoundary) Write(body []byte) (int, error) { return len(body), nil }

type w3dFailingWriter struct{ *httptest.ResponseRecorder }

func (w w3dFailingWriter) Write([]byte) (int, error) {
	return 0, errors.New("private transport failure")
}

func w3dExpiringCallback(t *testing.T, wrap func(http.ResponseWriter, func()) http.ResponseWriter, after func(http.ResponseWriter)) (http.Handler, *signinDeliveryOwner, *http.Request) {
	t.Helper()
	c, _, _, _, r, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	result, _, expiry := signinDeliveryResult(t, c, session.PersistentSession)
	owner := &signinDeliveryOwner{result: result}
	c.Signin.Complete = owner
	now := c.Now()
	c.Now = func() time.Time { return now }
	h, err := oauthhttp.NewCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	h, err = identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/reference", Middleware: identityhttp.Middleware{Name: "final-response-expiry", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(wrap(w, func() { now = expiry }), r)
			if after != nil {
				after(w)
			}
		})
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	return h, owner, r
}

// A refused final response whose body write fails reports that failure and
// still delivers nothing.
func TestW3DSharedCallbackRefusedBodyWriteFailure(t *testing.T) {
	h, owner, r := w3dExpiringCallback(t, func(w http.ResponseWriter, before func()) http.ResponseWriter {
		return signinDeliveryWriteBoundary{ResponseWriter: w, before: before}
	}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w3dFailingWriter{w}, r)
	requireNoSigninCredentials(t, w)
	if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || w.Header().Get("Location") != "" || owner.calls != 1 {
		t.Fatal("a refused response with a failing body write delivered state", w.Code, w.Body.String())
	}
}

// ReadFrom after a refused, not yet rendered final response renders the
// unavailable body once and copies nothing.
func TestW3DSharedCallbackRefusedReadFromRendersOnce(t *testing.T) {
	var copied int64
	var copyErr error
	h, owner, r := w3dExpiringCallback(t, func(w http.ResponseWriter, before func()) http.ResponseWriter {
		return w3dBodylessBoundary{ResponseWriter: w, before: before}
	}, func(w http.ResponseWriter) {
		copied, copyErr = w.(io.ReaderFrom).ReadFrom(strings.NewReader("middleware-owned"))
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(callbackReadFromWriter{w}, r)
	requireNoSigninCredentials(t, w)
	if copied != 0 || !errors.Is(copyErr, identityhttp.ErrUnavailable) {
		t.Fatal("ReadFrom copied into a refused response", copied, copyErr)
	}
	requireRefusal(t, w, http.StatusServiceUnavailable)
	if strings.Contains(w.Body.String(), "middleware-owned") || w.Header().Get("Location") != "" || owner.calls != 1 {
		t.Fatal("a refused response carried middleware output or a redirect", w.Body.String())
	}
}
