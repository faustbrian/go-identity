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

// OrganizationMemberListRequest selects one existing organization's native
// membership page under the original caller's session bearer. Client and Origin
// use OrganizationGetRequest's canonical verified loopback TLS profile, restricted
// to HTTP/1. Bearer omits the Bearer prefix; an empty value explicitly selects
// an anonymous native rejection probe, never ambient cookies.
//
// OrganizationID is mandatory. Cursor is the original native exclusive user-ID
// continuation, not a self-organization inventory's opaque cursor. Both use the
// native 1..128-byte UTF-8 bounded-ID shape, excluding ASCII whitespace/controls
// and DEL, without trimming or normalization. Empty Cursor omits the query.
// Limit zero omits the optional query and leaves the native default (100)
// unchanged; otherwise it is 1..100. No tenant, actor, role or membership override
// is accepted. These inputs grant no authority: current native authentication,
// membership and policy authorize every page. Do not mutate inputs or client
// configuration while the request or response is in use.
type OrganizationMemberListRequest struct {
	Client         *http.Client
	Origin         string
	Bearer         string
	OrganizationID string
	Limit          uint16
	Cursor         identity.UserID
}

// Format withholds bearer, organization selection, cursor and client custody.
func (OrganizationMemberListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationMemberListRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed credentials and selection.
func (OrganizationMemberListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_member_list_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (OrganizationMemberListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_member_list_serialization"}
}

// IdentitytestOrganizationMemberList sends one bodyless
// GET /v1/organization/member/list with exactly the original escaped
// organizationID, optional canonical limit, optional original exclusive user-ID
// cursor and bearer, or no credentials when Bearer is empty. It is unavailable
// outside tests. It never uses the caller's jar, adopts response cookies, sends
// Origin, CSRF or idempotency metadata, follows redirects, traverses pagination,
// automatically retries, selects active organizations or accesses native storage.
//
// The original verified HTTPS response is returned unread and untranslated,
// including current organization/caller membership, member pages, denials and
// redirects. A nil error reports HTTP completion, not access or membership.
// Pages are live native reads, not a held snapshot. The caller must interpret
// the native result and promptly close the body. Never log or serialize the
// response: its Request retains bearer, organization and cursor custody.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections. It never changes caller-owned client
// or jar configuration or revokes the native session. Errors contain fixed text
// or original context errors, never URLs, credentials, IDs or response bodies.
func IdentitytestOrganizationMemberList(owner testing.TB, ctx context.Context, req OrganizationMemberListRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_member_list"}
	// Match http/organization/decode.go's ListMembers query and boundedID
	// exactly. Unlike ListOrganizations, the exclusive cursor is a user ID.
	if !validOrganizationUpdateID(req.OrganizationID) || req.Limit > 100 || req.Cursor != "" && !validOrganizationUpdateID(string(req.Cursor)) {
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
	// Keep OrganizationGet's single-request HTTP/1 transport custody; reject
	// protocol opt-ins before Clone initializes caller-owned configuration.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	query := url.Values{"organizationID": {req.OrganizationID}}
	if req.Limit != 0 {
		query.Set("limit", strconv.FormatUint(uint64(req.Limit), 10))
	}
	if req.Cursor != "" {
		query.Set("cursor", string(req.Cursor))
	}
	endpoint.Path, endpoint.RawQuery = "/v1/organization/member/list", query.Encode()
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
