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

// OrganizationAdminTeamListRequest selects one organization's native manager
// team inventory, not the current user's team admissions. Client and Origin use
// OrganizationGetRequest's canonical verified loopback TLS profile, restricted
// to HTTP/1. Bearer is the original issued session token without its prefix;
// empty explicitly selects an anonymous rejection probe, never ambient cookies.
//
// OrganizationID and nonempty Cursor retain their exact native bounded-ID
// shape: 1..128 UTF-8 bytes, excluding ASCII whitespace/controls and DEL, without
// trimming or normalization. Cursor is an exclusive team ID, not an opaque
// organization cursor. Limit is required, from 1 through 100. No user, tenant,
// role, membership or active-organization override is accepted. IDs select data;
// only current native manager/session/team-read policy authorizes access.
// Do not mutate inputs or client configuration during the request or response.
type OrganizationAdminTeamListRequest struct {
	Client         *http.Client
	Origin         string
	Bearer         string
	OrganizationID string
	Limit          uint16
	Cursor         string
}

// Format withholds borrowed bearer, selectors and client custody.
func (OrganizationAdminTeamListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationAdminTeamListRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed credentials and selectors.
func (OrganizationAdminTeamListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_admin_team_list_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (OrganizationAdminTeamListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_admin_team_list_serialization"}
}

// IdentitytestOrganizationAdminTeamList sends one bodyless
// GET /v1/organization/team/list with the original escaped organizationID,
// canonical required limit, optional original team-ID cursor and bearer, or no
// credentials when Bearer is empty. It is unavailable outside tests. It does
// not implement GetTeam: that committed operation is native-only, with no HTTP
// route. It never uses the caller's jar, adopts response cookies, sends Origin,
// CSRF or idempotency metadata, follows redirects, traverses pages, retries,
// selects an active organization, interprets authority or accesses storage.
//
// The original verified HTTPS response is returned unread and untranslated,
// including empty pages, continuations, denials and redirects. A nil error
// reports HTTP completion, not manager access. Pages are current native reads,
// not snapshots or authorization leases. The caller must interpret the native
// response and promptly close its body. Never log or serialize the response:
// its Request retains the bearer, organization and continuation custody.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including body reads. Test cleanup closes the body, cancels remaining IO and
// closes only cloned idle connections. Caller-owned client and jar settings
// and native sessions remain unchanged. Errors contain fixed text or original
// context errors, never URLs, credentials, IDs or response bodies.
func IdentitytestOrganizationAdminTeamList(owner testing.TB, ctx context.Context, req OrganizationAdminTeamListRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_admin_team_list"}
	// Match http/organization/team_membership.go's decodeTeamQuery, not the
	// separately encoded organization-inventory continuation.
	if !validOrganizationUpdateID(req.OrganizationID) || req.Limit < 1 || req.Limit > 100 ||
		req.Cursor != "" && !validOrganizationUpdateID(req.Cursor) {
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
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	query := url.Values{"organizationID": {req.OrganizationID}, "limit": {strconv.FormatUint(uint64(req.Limit), 10)}}
	if req.Cursor != "" {
		query.Set("cursor", req.Cursor)
	}
	endpoint.Path, endpoint.RawQuery = "/v1/organization/team/list", query.Encode()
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
