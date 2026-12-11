package identitytest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const sessionSignoutTestCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestIdentitytestSessionSignoutSendsOriginalCookieAndConfirmsNativeDeletion(t *testing.T) {
	for _, sameSite := range []http.SameSite{http.SameSiteLaxMode, http.SameSiteStrictMode} {
		t.Run(fmt.Sprint(sameSite), func(t *testing.T) {
			deletion := sessionSignoutTestDeletion(t, sameSite)
			origin, _ := url.Parse("https://127.0.0.1:8443")
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal("could not create isolated signout jar")
			}
			jar.SetCookies(origin, []*http.Cookie{{Name: deletion.Name, Value: "synthetic-signout-original", Path: "/", Secure: true, HttpOnly: true, SameSite: sameSite}})
			var calls int
			body := &sessionSignoutTestBody{Reader: strings.NewReader(sessionSignoutTestSuccess())}
			client := &http.Client{Jar: jar, Transport: sessionSignoutTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				wire, readErr := io.ReadAll(r.Body)
				if readErr != nil || string(wire) != "{}" || r.Method != http.MethodPost || r.URL.String() != origin.String()+"/v1/session/signout" || r.ContentLength != 2 || r.GetBody != nil {
					t.Error("signout changed the exact native POST or made it replayable")
				}
				if r.Header.Get("Origin") != origin.String() || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != sessionSignoutTestCSRF || len(r.Header.Values("X-CSRF-Token")) != 1 {
					t.Error("signout changed original Origin or synchronizer custody")
				}
				cookie, cookieErr := r.Cookie(deletion.Name)
				if cookieErr != nil || cookie.Value != "synthetic-signout-original" || len(r.Cookies()) != 1 {
					t.Error("signout failed to use the original client jar")
				}
				for _, name := range []string{"Authorization", "X-API-Key", "Idempotency-Key"} {
					if len(r.Header.Values(name)) != 0 {
						t.Error("signout introduced alternate authority or replay intent")
					}
				}
				return sessionSignoutTestResponse(r, http.StatusOK, body, deletion), nil
			})}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := sendSessionSignout(ctx, client, origin, sessionSignoutTestCSRF, deletion); err != nil {
				t.Fatal("native authenticated signout was not confirmed")
			}
			if calls != 1 || body.closes != 1 || client.Jar != jar || len(jar.Cookies(origin)) != 0 {
				t.Fatal("signout lost one-shot response cleanup or original-jar deletion")
			}
		})
	}
}

func TestIdentitytestSessionSignoutRejectsUnconfirmedResultsAndClosesBody(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
	}{
		{"denied", 403, `{"signedOut":false,"clearBearer":false,"commitOutcome":"none","error":"denied"}`},
		{"uncertain", 503, `{"signedOut":false,"clearBearer":false,"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","commitOutcome":"unknown","error":"unavailable"}`},
		{"redirect", 307, sessionSignoutTestSuccess()},
		{"not signed out", 200, `{"signedOut":false,"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","commitOutcome":"committed"}`},
		{"absent session", 200, `{"signedOut":true,"commitOutcome":"none"}`},
		{"no command", 200, `{"signedOut":true,"commitOutcome":"committed"}`},
		{"error present", 200, `{"signedOut":true,"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","commitOutcome":"committed","error":"unavailable"}`},
		{"bearer selection", 200, `{"signedOut":true,"clearBearer":true,"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","commitOutcome":"committed"}`},
		{"incomplete JSON", 200, `{"signedOut":true`},
		{"oversized response", 200, strings.Repeat(" ", maximumPasswordLoginBytes+1) + sessionSignoutTestSuccess()},
	} {
		t.Run(test.name, func(t *testing.T) {
			deletion := sessionSignoutTestDeletion(t, http.SameSiteLaxMode)
			var calls int
			body := &sessionSignoutTestBody{Reader: strings.NewReader(test.body)}
			client := &http.Client{
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
				Transport: sessionSignoutTestTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					response := sessionSignoutTestResponse(r, test.status, body, deletion)
					response.Header.Set("Location", "https://127.0.0.1:8443/other")
					return response, nil
				}),
			}
			origin, _ := url.Parse("https://127.0.0.1:8443")
			if err := sendSessionSignout(t.Context(), client, origin, sessionSignoutTestCSRF, deletion); err == nil || calls != 1 || body.closes != 1 || body.readBytes > maximumPasswordLoginBytes+1 {
				t.Fatal("unconfirmed signout succeeded, replayed or lost bounded response cleanup")
			}
		})
	}
}

func TestIdentitytestSessionSignoutRequiresExactDeletionAndResponsePolicy(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*http.Response, http.Cookie)
	}{
		{"no deletion", func(r *http.Response, _ http.Cookie) { r.Header.Del("Set-Cookie") }},
		{"additional cookie", func(r *http.Response, c http.Cookie) { r.Header.Add("Set-Cookie", c.String()) }},
		{"different name", func(r *http.Response, c http.Cookie) { c.Name += "_other"; r.Header.Set("Set-Cookie", c.String()) }},
		{"nonempty value", func(r *http.Response, c http.Cookie) {
			c.Value = "synthetic-wrong-result"
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"different path", func(r *http.Response, c http.Cookie) { c.Path = "/other"; r.Header.Set("Set-Cookie", c.String()) }},
		{"domain cookie", func(r *http.Response, c http.Cookie) { c.Domain = "127.0.0.1"; r.Header.Set("Set-Cookie", c.String()) }},
		{"not secure", func(r *http.Response, c http.Cookie) { c.Secure = false; r.Header.Set("Set-Cookie", c.String()) }},
		{"not HttpOnly", func(r *http.Response, c http.Cookie) { c.HttpOnly = false; r.Header.Set("Set-Cookie", c.String()) }},
		{"different SameSite", func(r *http.Response, c http.Cookie) {
			c.SameSite = http.SameSiteStrictMode
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"partitioned", func(r *http.Response, c http.Cookie) { c.Partitioned = true; r.Header.Set("Set-Cookie", c.String()) }},
		{"not deletion", func(r *http.Response, c http.Cookie) { c.MaxAge = 0; r.Header.Set("Set-Cookie", c.String()) }},
		{"different expiry", func(r *http.Response, c http.Cookie) {
			c.Expires = c.Expires.Add(time.Second)
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"not JSON", func(r *http.Response, _ http.Cookie) { r.Header.Set("Content-Type", "text/plain") }},
		{"no no-store", func(r *http.Response, _ http.Cookie) { r.Header.Del("Cache-Control") }},
		{"no nosniff", func(r *http.Response, _ http.Cookie) { r.Header.Del("X-Content-Type-Options") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			deletion := sessionSignoutTestDeletion(t, http.SameSiteLaxMode)
			body := &sessionSignoutTestBody{Reader: strings.NewReader(sessionSignoutTestSuccess())}
			client := &http.Client{Transport: sessionSignoutTestTransport(func(r *http.Request) (*http.Response, error) {
				response := sessionSignoutTestResponse(r, http.StatusOK, body, deletion)
				test.change(response, deletion)
				return response, nil
			})}
			origin, _ := url.Parse("https://127.0.0.1:8443")
			if err := sendSessionSignout(t.Context(), client, origin, sessionSignoutTestCSRF, deletion); err == nil || body.closes != 1 {
				t.Fatal("signout accepted a changed deletion projection or response policy")
			}
		})
	}
}

func TestIdentitytestSessionSignoutPreservesUncertaintyAndDoesNotReplay(t *testing.T) {
	for _, stage := range []string{"transport", "body", "close", "canceled"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			deletion := sessionSignoutTestDeletion(t, http.SameSiteLaxMode)
			privateErr := errors.New("synthetic-private-diagnostic")
			body := &sessionSignoutTestBody{Reader: strings.NewReader(sessionSignoutTestSuccess())}
			var calls int
			client := &http.Client{Transport: sessionSignoutTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if stage == "transport" {
					return nil, privateErr
				}
				if stage == "canceled" {
					cancel()
				}
				if stage == "body" {
					body.readErr = privateErr
				}
				if stage == "close" {
					body.closeErr = privateErr
				}
				return sessionSignoutTestResponse(r, http.StatusOK, body, deletion), nil
			})}
			origin, _ := url.Parse("https://127.0.0.1:8443")
			err := sendSessionSignout(ctx, client, origin, sessionSignoutTestCSRF, deletion)
			if err == nil || strings.Contains(err.Error(), "synthetic-private") || calls != 1 || stage != "transport" && body.closes != 1 {
				t.Fatal("uncertain signout succeeded, retried, leaked diagnostics or lost cleanup")
			}
			if stage == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatal("signout did not preserve original cancellation")
			}
		})
	}
}

func TestIdentitytestSessionSignoutRequiresLifecycleAndValidConfiguration(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		var invalid identity.InvalidInputError
		if !errors.As(IdentitytestSessionSignout(owner, t.Context(), SessionSignoutRequest{}), &invalid) {
			t.Fatal("signout accepted absent test ownership")
		}
	}
	var invalid identity.InvalidInputError
	if !errors.As(IdentitytestSessionSignout(t, nil, SessionSignoutRequest{}), &invalid) {
		t.Fatal("signout accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(IdentitytestSessionSignout(t, ctx, SessionSignoutRequest{}), context.Canceled) {
		t.Fatal("signout lost original cancellation before IO")
	}
	ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if !errors.Is(IdentitytestSessionSignout(t, ctx, SessionSignoutRequest{}), context.DeadlineExceeded) {
		t.Fatal("signout lost original expired deadline before IO")
	}
	for _, test := range []struct {
		name   string
		change func(*SessionSignoutRequest)
	}{
		{"no client", func(r *SessionSignoutRequest) { r.Client = nil }},
		{"no jar", func(r *SessionSignoutRequest) { r.Client.Jar = nil }},
		{"typed nil jar", func(r *SessionSignoutRequest) { var jar *cookiejar.Jar; r.Client.Jar = jar }},
		{"no explicit transport", func(r *SessionSignoutRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *SessionSignoutRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no fixture roots", func(r *SessionSignoutRequest) { r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil }},
		{"nonloopback origin", func(r *SessionSignoutRequest) { r.Origin = "https://example.invalid:8443" }},
		{"origin path", func(r *SessionSignoutRequest) { r.Origin += "/" }},
		{"no synchronizer", func(r *SessionSignoutRequest) { r.CSRF = "" }},
		{"invalid synchronizer", func(r *SessionSignoutRequest) { r.CSRF = "synthetic-private-invalid" }},
		{"invalid policy", func(r *SessionSignoutRequest) { r.CookiePolicy = session.CookiePolicy{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity", SameSite: http.SameSiteLaxMode})
			if err != nil {
				t.Fatal("could not select native signout policy")
			}
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal("could not create isolated signout jar")
			}
			request := SessionSignoutRequest{
				Client: &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}},
				Origin: "https://127.0.0.1:8443", CSRF: sessionSignoutTestCSRF, CookiePolicy: policy,
			}
			test.change(&request)
			var invalid identity.InvalidInputError
			if err := IdentitytestSessionSignout(t, t.Context(), request); !errors.As(err, &invalid) || strings.Contains(err.Error(), "synthetic-private") {
				t.Fatal("signout did not reject invalid configuration before IO")
			}
		})
	}
}

func TestIdentitytestSessionSignoutRequestDoesNotExportCredentials(t *testing.T) {
	request := SessionSignoutRequest{CSRF: "synthetic-private-synchronizer", Origin: "https://synthetic-private.invalid"}
	for _, value := range []any{request, &request} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(format, value), "synthetic-private") {
				t.Fatal("signout request formatting disclosed borrowed custody")
			}
		}
		if _, err := json.Marshal(value); err == nil || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("signout request permitted implicit credential export")
		}
	}
	if _, err := request.MarshalText(); err == nil || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("signout request permitted implicit text export")
	}
}

type sessionSignoutTestTransport func(*http.Request) (*http.Response, error)

func (f sessionSignoutTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	return f(r)
}

type sessionSignoutTestBody struct {
	io.Reader
	readErr   error
	closeErr  error
	readBytes int
	closes    int
}

func (b *sessionSignoutTestBody) Read(p []byte) (int, error) {
	if b.readErr != nil {
		return 0, b.readErr
	}
	n, err := b.Reader.Read(p)
	b.readBytes += n
	return n, err
}

func (b *sessionSignoutTestBody) Close() error {
	b.closes++
	return b.closeErr
}

func sessionSignoutTestDeletion(t testing.TB, sameSite http.SameSite) http.Cookie {
	t.Helper()
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity", SameSite: sameSite})
	if err != nil {
		t.Fatal("could not select native signout cookie policy")
	}
	deletion, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("could not obtain native signout deletion projection")
	}
	return deletion
}

func sessionSignoutTestSuccess() string {
	// Successful native signout also retains its recovery locator. The toolkit
	// consumes only the terminal result, without rejecting that native field.
	return `{"signedOut":true,"clearBearer":false,"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","commitOutcome":"committed","recovery":{"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","operationID":"session.revoke_one"}}`
}

func sessionSignoutTestResponse(r *http.Request, status int, body io.ReadCloser, deletion http.Cookie) *http.Response {
	header := make(http.Header)
	header.Set("Content-Type", "application/json")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Set-Cookie", deletion.String())
	return &http.Response{StatusCode: status, Header: header, Body: body, Request: r}
}
