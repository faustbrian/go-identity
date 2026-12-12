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

// AccountListRequest selects one native linked-account read. Client and Origin
// use PasswordLoginRequest's canonical verified loopback TLS profile, restricted
// to HTTP/1. Session is an adopted original ordinary cookie for that exact
// origin; nil explicitly selects an anonymous native result. The caller's
// Client.Jar is never used. Inputs and client configuration must not be mutated
// concurrently with this call.
type AccountListRequest struct {
	Client  *http.Client
	Origin  string
	Session *SessionFixture
}

// Format withholds session custody and client configuration from diagnostics.
func (AccountListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AccountListRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed session custody.
func (AccountListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "account_list_serialization"}
}

// MarshalText refuses implicit textual export of borrowed session custody.
func (AccountListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "account_list_serialization"}
}

// IdentitytestAccountList sends one bodyless, queryless GET /v1/account/list
// using only the adopted original ordinary cookie, or no credentials when
// Session is nil. It is unavailable outside tests. The native account-list
// contract (http/oauth/account_list.go and account_list_wire.go) selects no
// Origin, bearer, CSRF proof, idempotency key or subject override. The helper
// creates no authority, calls no provider, follows no redirect and makes no
// helper-level retry. It never refreshes a session or adopts response cookies.
//
// The original verified HTTPS response is returned unread and untranslated,
// including empty lists, denials and redirects. Nil error means HTTP completed,
// not that the server authenticated or authorized the read. The caller must
// interpret the native response and promptly close its body. Never log or
// serialize the response: its Request retains any original session cookie.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, purges helper-owned
// cookie copies, cancels remaining IO and closes only cloned idle connections.
// It does not modify the caller's client/jar or sign out the server session.
// Errors omit URLs, credentials, response bodies and private transport details.
func IdentitytestAccountList(owner testing.TB, ctx context.Context, req AccountListRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "account_list"}
	endpoint, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// As in organization_active_selection.go, reject a different protocol
	// before Clone can initialize it on the caller's transport.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	var jar CookieJar
	if req.Session != nil {
		cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *req.Session})
		if err != nil {
			return nil, err
		}
		jar = cookies.Jar
		owner.Cleanup(jar.state.close)
		if !sameCookieOrigin(endpoint, jar.state.origin) {
			jar.state.close()
			return nil, invalid
		}
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	// A fresh HTTP/1 transport cannot inherit a multiplexed stream retry
	// policy for this bodyless lookup (organization_active_selection.go).
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	handedOff := false
	defer func() {
		if !handedOff {
			cancel()
			owned.CloseIdleConnections()
			if jar.state != nil {
				jar.state.close()
			}
		}
	}()
	endpoint.Path = "/v1/account/list"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, invalid
	}
	if jar.state != nil {
		// SessionGet selects its one live original cookie before IO, without
		// rechecking expiry after a native response has already completed.
		original := jar.Cookies(endpoint)
		if len(original) != 1 {
			return nil, identity.ConflictError{}
		}
		request.AddCookie(original[0])
	}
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
