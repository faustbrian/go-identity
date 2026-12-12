package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// AccountProviderInfoRequest selects one native linked-provider metadata read.
// Client and Origin use PasswordLoginRequest's canonical verified loopback TLS
// profile, restricted to HTTP/1. Session is an adopted original ordinary cookie
// for that exact origin; nil explicitly selects an anonymous native denial.
// AccountID is the exact case-sensitive native account selector, not authority
// to read it. The caller's Client.Jar is never used. Inputs and client
// configuration must not be mutated concurrently with this call or response.
type AccountProviderInfoRequest struct {
	Client    *http.Client
	Origin    string
	Session   *SessionFixture
	AccountID identity.AccountID
}

// Format withholds account selection, session custody and client configuration.
func (AccountProviderInfoRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AccountProviderInfoRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed session and account custody.
func (AccountProviderInfoRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "account_provider_info_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (AccountProviderInfoRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "account_provider_info_serialization"}
}

// IdentitytestAccountProviderInfo sends one bodyless GET
// /v1/account/provider-info with exactly the native accountID selector and the
// adopted original ordinary cookie, or no credentials when Session is nil.
// It is unavailable outside tests. The native contract (http/oauth/provider_info.go)
// selects no Origin, bearer, key, CSRF proof, idempotency key or subject override.
// The helper creates no authority, calls no provider, follows no redirect and
// makes no helper-level retry. It never authenticates or authorizes locally,
// retrieves or refreshes provider tokens, mutates accounts or sessions, adopts
// response cookies or accesses native storage.
//
// The original verified HTTPS response is returned unread and untranslated,
// including safe metadata, denials and redirects. Nil error means HTTP completed,
// not that the server authorized access. Token version grants no refresh authority.
// The caller must interpret the native response and promptly close its body.
// Never log or serialize the response: its Request retains the original cookie
// and account selection.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, purges helper-owned
// cookie copies, cancels remaining IO and closes only cloned idle connections.
// It does not modify the caller's client/jar or sign out the server session.
// Errors omit URLs, credentials, account IDs, bodies and transport details.
func IdentitytestAccountProviderInfo(owner testing.TB, ctx context.Context, req AccountProviderInfoRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "account_provider_info"}
	if _, err := identity.ParseAccountID(string(req.AccountID)); err != nil {
		return nil, invalid
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// Match AuditGet's single-request HTTP/1 boundary; reject protocol opt-ins
	// before Clone can initialize the caller's transport.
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
		if !sameCookieOrigin(endpoint, jar.state.origin) || !isOriginalAccountProviderInfoCookie(jar.state.policy.Name) {
			jar.state.close()
			return nil, invalid
		}
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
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
	endpoint.Path = "/v1/account/provider-info"
	endpoint.RawQuery = url.Values{"accountID": {string(req.AccountID)}}.Encode()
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

// This toolkit accepts ordinary session custody, not account-set, account-slot
// or impersonation profiles. It does not add native provider-info policy.
func isOriginalAccountProviderInfoCookie(name string) bool {
	return name != "__Host-identity-account-set" && !strings.HasPrefix(name, "__Host-identity-account-slot-") &&
		name != "__Host-identity_impersonation" && name != "__Host-identity_impersonation_csrf"
}
