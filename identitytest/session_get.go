package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// SessionGetRequest selects one native ordinary-cookie session read. Client and
// Origin use PasswordLoginRequest's canonical verified loopback TLS profile.
// Session must be a nonnil adopted original ordinary cookie belonging to that
// exact HTTPS origin. The caller's Client.Jar is never used. Inputs and client
// configuration must not be mutated concurrently with this call.
//
// ReferenceOrigin optionally selects the fixture's trusted logical HTTPS DNS
// origin, independently validated with PasskeyLoginRequest's Reference routing
// profile. Only the new request's HTTP Host and Origin change; physical URL,
// verified TLS and original adopted cookie origin do not. It must come from the
// original fixture configuration, not a response redirect or untrusted input.
// Empty preserves the default physical Host and Origin without any inference.
type SessionGetRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	Session         *SessionFixture
}

// Format withholds session custody and client configuration from diagnostics.
func (SessionGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SessionGetRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed session custody.
func (SessionGetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_get_serialization"}
}

// MarshalText refuses implicit textual export of borrowed session custody.
func (SessionGetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_get_serialization"}
}

// IdentitytestSessionGet sends one bodyless, query-free GET /v1/session/get
// using only the adopted original ordinary cookie and selected exact Origin.
// An explicit ReferenceOrigin selects only HTTP authority at the same verified
// physical listener; the default contract is unchanged. It is unavailable
// outside tests. It creates no authority, selects no bearer, key,
// CSRF proof or subject override, follows no redirect and makes no helper-level
// retry. It never refreshes or reissues a session or adopts response cookies.
//
// The original verified HTTPS response is returned unread and untranslated,
// including optional nested enrichment, unauthenticated results and denials.
// Nil error means HTTP completed, not that the server authenticated the cookie.
// The caller must interpret the native response and promptly close its body.
// Never log or serialize the response: its Request retains the session cookie.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, purges helper-owned
// cookie copies, cancels remaining IO and closes only cloned idle connections.
// It does not modify the caller's client/jar or sign out the server session.
// Errors omit URLs, credentials, response bodies and private transport details.
func IdentitytestSessionGet(owner testing.TB, ctx context.Context, req SessionGetRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "session_get"}
	if req.Session == nil {
		return nil, invalid
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	var referenceRoute *passkeyReferenceRoute
	if req.ReferenceOrigin != "" {
		selected, _, err := newPasskeyReferenceRoute(req.Client, req.Origin, req.ReferenceOrigin)
		if err != nil {
			return nil, err
		}
		referenceRoute = &selected
	}
	cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *req.Session})
	if err != nil {
		return nil, err
	}
	jar := cookies.Jar
	owner.Cleanup(jar.state.close)
	if !sameCookieOrigin(endpoint, jar.state.origin) {
		jar.state.close()
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	handedOff := false
	defer func() {
		if !handedOff {
			cancel()
			client.Transport.(*http.Transport).CloseIdleConnections()
			jar.state.close()
		}
	}()
	endpoint.Path = "/v1/session/get"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, invalid
	}
	request.Header.Set("Origin", req.Origin)
	if referenceRoute != nil {
		if err := referenceRoute.apply(request); err != nil {
			return nil, err
		}
	}
	// Select the one live cookie as part of this request. Do not re-evaluate
	// its expiry after the server has already returned a native response.
	original := jar.Cookies(endpoint)
	if len(original) != 1 {
		return nil, identity.ConflictError{}
	}
	request.AddCookie(original[0])
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	handedOff = true
	return response, nil
}
