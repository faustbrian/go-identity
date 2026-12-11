package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SessionCookieRefreshRequest selects one original ordinary-cookie session for
// native refresh. Client and Origin use PasswordLoginRequest's canonical,
// verified loopback TLS profile. Session is the original successful signin's
// SessionFixture, not a jar's current cookie. Its origin must match Origin.
// CSRF is the caller's current native synchronizer and ExpectedVersion is the
// exact positive native session version. The server owns authentication,
// refresh eligibility and rotation; the helper does not read or infer them.
//
// Client.Jar is neither consulted nor updated: the cloned request client has
// no jar. Native refresh delivers both session and CSRF successor cookies,
// whereas CookieJar deliberately supports only one ordinary session cookie.
// Callers own the complete response and any explicit successor adoption.
// Do not mutate inputs/client configuration during the operation, reuse an
// original fixture after rotation, or infer safe retry from a transport error.
type SessionCookieRefreshRequest struct {
	Client          *http.Client
	Origin          string
	Session         SessionFixture
	CSRF            string
	ExpectedVersion uint64
}

// Format withholds synchronizer, origin, client and original cookie custody.
func (SessionCookieRefreshRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SessionCookieRefreshRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (SessionCookieRefreshRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_cookie_refresh_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (SessionCookieRefreshRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_cookie_refresh_serialization"}
}

// IdentitytestSessionCookieRefresh sends exactly one POST /v1/session/refresh
// with one original ordinary session cookie, exact Origin and CSRF headers,
// and only expectedVersion in JSON. It is unavailable outside tests. It never
// adds a request key, follows redirects, retries, recovers an uncertain result,
// reads current session state or selects another credential/profile.
//
// The original response is returned unread and untouched, including both
// successor cookies, denials, conflicts and uncertain commits. Nil error means
// HTTP completed, not that refresh committed. The caller must interpret the
// native outcome and promptly close the body. Never log or serialize the
// response: its headers and Request retain credential custody. The helper
// neither changes the fixture nor consumes, adopts or clears response cookies.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, cancels remaining
// IO and closes only the cloned transport's idle connections, not the original
// client/jar or server session. Errors disclose only fixed text or original
// context errors, never transport details, URLs, credentials or response data.
func IdentitytestSessionCookieRefresh(owner testing.TB, ctx context.Context, req SessionCookieRefreshRequest) (*http.Response, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "session_cookie_refresh"}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil || req.ExpectedVersion == 0 {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(req.Session, origin)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		ExpectedVersion uint64 `json:"expectedVersion"`
	}{req.ExpectedVersion})
	if err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	// The native refresh response has two cookies (http/session/refresh.go).
	// Preserve their caller ownership instead of feeding the single-cookie jar.
	client.Jar = nil
	response, err := sendSessionCookieRefresh(owner, ctx, client, origin, req.CSRF, cookie, body)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

func originalRefreshCookie(fixture SessionFixture, origin *url.URL) (http.Cookie, error) {
	invalid := identity.InvalidInputError{Field: "session_cookie_refresh"}
	if fixture.state == nil {
		return http.Cookie{}, invalid
	}
	state := fixture.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return http.Cookie{}, identity.ConflictError{}
	}
	if !sameCookieOrigin(origin, state.origin) || !ordinarySessionCookie(&state.cookie, state.policy, false) {
		return http.Cookie{}, invalid
	}
	// CookieJar also retains the original absolute expiry rather than restarting
	// Max-Age (session_cookie.go). Explicit custody must not bypass that expiry.
	if !state.cookie.Expires.IsZero() && !time.Now().Before(state.cookie.Expires) {
		return http.Cookie{}, identity.ConflictError{}
	}
	return http.Cookie{Name: state.cookie.Name, Value: state.cookie.Value}, nil
}

func sendSessionCookieRefresh(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, csrf string, cookie http.Cookie, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/session/refresh", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "session_cookie_refresh"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&cookie)
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
