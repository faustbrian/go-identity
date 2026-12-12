package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// AuditGetRequest selects one native audit record read. Client and Origin use
// PasswordLoginRequest's canonical verified loopback TLS profile. Session must
// be a nonnil adopted original ordinary cookie belonging to that exact origin.
// RecordID is the original case-sensitive native audit identity; it grants no
// access. The caller's Client.Jar is never used. The client must permit HTTP/1.1
// without opting into HTTP/2. Inputs and client configuration must not be
// mutated concurrently with this call or while its response is in use.
type AuditGetRequest struct {
	Client   *http.Client
	Origin   string
	Session  *SessionFixture
	RecordID identity.AuditID
}

// Format withholds record selection, session custody and client configuration.
func (AuditGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AuditGetRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed session and record custody.
func (AuditGetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "audit_get_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (AuditGetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "audit_get_serialization"}
}

// IdentitytestAuditGet sends one bodyless GET /v1/audit/get with exactly the
// native recordID query selector, adopted original ordinary cookie and Origin.
// It is unavailable outside tests. It creates no authority, selects no bearer,
// key, CSRF proof, idempotency key or subject override, follows no redirect and
// makes no helper-level retry. It never authenticates or authorizes locally,
// refreshes a session, adopts response cookies or accesses native storage.
//
// The original verified HTTPS response is returned unread and untranslated,
// including permission-filtered projections, denials and redirects. Nil error
// means HTTP completed, not that the server authorized access to the record.
// The caller must interpret the native response and promptly close its body.
// Never log or serialize the response: its Request retains the session cookie.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, purges helper-owned
// cookie copies, cancels remaining IO and closes only cloned idle connections.
// It does not modify the caller's client/jar or sign out the server session.
// Errors omit URLs, credentials, record IDs, bodies and transport details.
func IdentitytestAuditGet(owner testing.TB, ctx context.Context, req AuditGetRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "audit_get"}
	if req.Session == nil || !req.RecordID.Valid() {
		return nil, invalid
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// Match OrganizationActiveGet's single-request HTTP/1 transport boundary;
	// reject protocol opt-ins before Clone can initialize the caller's transport.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *req.Session})
	if err != nil {
		return nil, err
	}
	jar := cookies.Jar
	owner.Cleanup(jar.state.close)
	if !sameCookieOrigin(endpoint, jar.state.origin) || !isOriginalAuditReadCookie(jar.state.policy.Name) {
		jar.state.close()
		return nil, invalid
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
			jar.state.close()
		}
	}()
	endpoint.Path = "/v1/audit/get"
	endpoint.RawQuery = url.Values{"recordID": {string(req.RecordID)}}.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, invalid
	}
	// Select the one live cookie before IO, as SessionGet does; its later
	// expiry must not discard an already completed native response.
	original := jar.Cookies(endpoint)
	if len(original) != 1 {
		return nil, identity.ConflictError{}
	}
	request.AddCookie(original[0])
	request.Header.Set("Origin", req.Origin)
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
