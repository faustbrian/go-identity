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
	"github.com/faustbrian/go-identity/session"
)

// OrganizationListRequest selects one native current-user organization page.
// Client and Origin use OrganizationAPIKeyListRequest's canonical verified
// loopback TLS profile, restricted to HTTP/1. Bearer is the original caller's
// already-issued native session token, without the Bearer prefix. Empty Bearer
// explicitly selects an anonymous native rejection probe, never ambient cookies.
// Limit is mandatory, from 1 through 200; zero does not select a default.
// Cursor is omitted when empty, otherwise it is an original server continuation
// of at most 512 ASCII letters, digits, hyphens or underscores. Its opaque bytes
// are preserved without decoding or interpreting private native cursor state.
//
// No organization, tenant, user, membership, role or active-selection override
// is accepted. Server authentication and current policy authorize each page;
// this request neither authenticates a token nor establishes membership locally.
// Do not mutate inputs/client configuration during the request or response.
type OrganizationListRequest struct {
	Client *http.Client
	Origin string
	Bearer string
	Limit  uint16
	Cursor string
}

// Format withholds bearer, continuation and client custody from diagnostics.
func (OrganizationListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationListRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed credentials and continuation.
func (OrganizationListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_list_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (OrganizationListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_list_serialization"}
}

// IdentitytestOrganizationList sends one bodyless GET /v1/organization/list
// with exactly the canonical required limit, optional opaque cursor and original
// bearer, or no credentials when Bearer is empty. It is unavailable outside
// tests. It never uses the caller's jar, adopts response cookies, sends Origin,
// CSRF or idempotency metadata, follows redirects, traverses pagination, selects
// active organizations or automatically retries. It does not derive credentials
// from ordinary cookies or access native storage.
//
// The original verified HTTPS response is returned unread and untranslated,
// including empty pages, continuations, denials and redirects. A nil error means
// HTTP completed, not that a page was authorized. The caller must interpret the
// native response and promptly close its body. Pages are live native reads, not
// a held snapshot. Never log or serialize the response: its Request retains the
// bearer and continuation. A next cursor grants no independent authority.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections. It never changes caller-owned client
// or jar configuration or revokes the native session. Errors contain fixed text
// or original context errors, never URLs, credentials, cursors or response bodies.
func IdentitytestOrganizationList(owner testing.TB, ctx context.Context, req OrganizationListRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_list"}
	// The native closed list query (http/organization/decode.go) has the same
	// limit and opaque transport alphabet as the committed API-key list helper.
	if req.Limit < 1 || req.Limit > 200 || !validAPIKeyListCursor(req.Cursor) {
		return nil, invalid
	}
	if req.Bearer != "" {
		if _, err := session.ParseToken(req.Bearer); err != nil {
			return nil, invalid
		}
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// Match the committed OrganizationActiveGet single-request HTTP/1 boundary;
	// reject protocol opt-ins before Clone initializes caller-owned state.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	query := url.Values{"limit": {strconv.FormatUint(uint64(req.Limit), 10)}}
	if req.Cursor != "" {
		query.Set("cursor", req.Cursor)
	}
	endpoint.Path, endpoint.RawQuery = "/v1/organization/list", query.Encode()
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
		}
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, invalid
	}
	if req.Bearer != "" {
		request.Header.Set("Authorization", "Bearer "+req.Bearer)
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
