package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// OrganizationMFASelfListRequest selects one native completed-MFA organization
// self-list page. Client and Origin use PasswordLoginRequest's canonical verified
// loopback TLS profile, restricted to HTTP/1. Session is the original adopted
// ordinary cookie for that exact origin; nil explicitly selects an anonymous
// negative exercise. The caller's Client.Jar is never used.
//
// Limit is required, from 1 through 200; zero does not select a default. Cursor
// is omitted when empty, otherwise it preserves an original opaque server
// continuation of at most 512 ASCII letters, digits, hyphens or underscores.
// Only the server determines completed MFA, current session evidence, membership
// and operation policy. A fixture or cursor grants no independent authority.
// Do not mutate inputs/client configuration during the request or response read.
type OrganizationMFASelfListRequest struct {
	Client  *http.Client
	Origin  string
	Session *SessionFixture
	Limit   uint16
	Cursor  string
}

// Format withholds session custody, continuation and client configuration.
func (OrganizationMFASelfListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationMFASelfListRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed credentials and continuation.
func (OrganizationMFASelfListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_mfa_self_list_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (OrganizationMFASelfListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_mfa_self_list_serialization"}
}

// IdentitytestOrganizationMFASelfList sends one bodyless GET
// /v1/organization/list with the canonical required limit, optional opaque cursor
// and original adopted ordinary cookie, or no credentials when Session is nil.
// It is unavailable outside tests. It adds no bearer, Origin header, CSRF,
// idempotency metadata, subject selector or authority override. It never uses the
// caller's jar, adopts response cookies, refreshes the session, follows redirects,
// traverses pagination or automatically retries. IdentitytestOrganizationList's
// separate bearer profile remains unchanged.
//
// The original verified HTTPS response is returned unread and untranslated,
// including empty pages, continuations, denials and redirects. A nil error means
// HTTP completed, not that the server authorized a page. The caller must interpret
// the native response and promptly close its body. Pages are live native reads,
// not a held snapshot. Never log or serialize the response: its Request retains
// the cookie and continuation. Server policy alone decides each read.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, purges helper-owned
// cookie copies, cancels remaining IO and closes only cloned idle connections.
// It never changes caller-owned client/jar configuration or revokes the session.
// Errors omit URLs, credentials, cursors, response bodies and transport details.
func IdentitytestOrganizationMFASelfList(owner testing.TB, ctx context.Context, req OrganizationMFASelfListRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_mfa_self_list"}
	// The native closed organization list query (http/organization/decode.go)
	// shares the existing bearer helper's limit and opaque transport alphabet.
	if req.Limit < 1 || req.Limit > 200 || !validAPIKeyListCursor(req.Cursor) {
		return nil, invalid
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// As in AccountList, reject protocol opt-ins before Clone initializes any
	// caller-owned state, then use a fresh HTTP/1 transport for the single read.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	jar, err := emailAddressReadCookieJar(owner, ctx, endpoint, req.Session)
	if err != nil {
		return nil, err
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
	query := url.Values{"limit": {strconv.FormatUint(uint64(req.Limit), 10)}}
	if req.Cursor != "" {
		query.Set("cursor", req.Cursor)
	}
	endpoint.Path, endpoint.RawQuery = "/v1/organization/list", query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, invalid
	}
	if jar.state != nil {
		// Select the one live original cookie before IO, as in AccountList.
		// Expiry after native completion must not discard the server response.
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
