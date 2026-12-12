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

// OrganizationMyTeamsRequest selects one organization's current-user native
// team inventory page. Client and Origin use OrganizationGetRequest's canonical
// verified loopback TLS profile, restricted to HTTP/1. Bearer is the original
// caller's issued native session token, without the Bearer prefix; an empty
// value explicitly selects an anonymous rejection probe, never ambient cookies.
//
// OrganizationID is mandatory. Limit is mandatory, from 1 through 100; zero
// does not select a default. Cursor is the original native exclusive team-ID
// continuation, not an opaque organization-inventory cursor. OrganizationID and
// nonempty Cursor use the native 1..128-byte UTF-8 bounded-ID shape, excluding
// ASCII whitespace/controls and DEL, without trimming or normalization. Empty
// Cursor omits the query. No arbitrary user, tenant, team, role, membership or
// active-organization override is accepted. These inputs grant no authority:
// native authentication and current exact admission authorize every page.
// Do not mutate inputs or client configuration during the request or response.
type OrganizationMyTeamsRequest struct {
	Client         *http.Client
	Origin         string
	Bearer         string
	OrganizationID string
	Limit          uint16
	Cursor         string
}

// Format withholds bearer, organization, continuation and client custody.
func (OrganizationMyTeamsRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationMyTeamsRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed credentials and selection.
func (OrganizationMyTeamsRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_my_teams_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (OrganizationMyTeamsRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_my_teams_serialization"}
}

// IdentitytestOrganizationMyTeams sends one bodyless
// GET /v1/organization/team/list-mine with exactly the original escaped
// organizationID, required canonical limit, optional original team-ID cursor
// and bearer, or no credentials when Bearer is empty. It is unavailable outside
// tests. It never uses the caller's jar, adopts response cookies, sends Origin,
// CSRF or idempotency metadata, follows redirects, traverses pagination, selects
// active organizations, automatically retries or accesses native storage.
//
// The original verified HTTPS response is returned unread and untranslated,
// including empty pages, continuations, denials and redirects. A nil error means
// HTTP completed, not that access was authorized or membership established.
// Pages are live native reads, not a held snapshot; a continuation grants no
// authority. The caller must interpret the native response and promptly close
// its body. Never log or serialize the response: its Request retains bearer,
// organization and continuation custody.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections. It never changes caller-owned client
// or jar configuration or revokes the native session. Errors contain fixed text
// or original context errors, never URLs, credentials, IDs or response bodies.
func IdentitytestOrganizationMyTeams(owner testing.TB, ctx context.Context, req OrganizationMyTeamsRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_my_teams"}
	// Match http/organization/team_membership.go's decodeTeamQuery, including
	// its mandatory limit and bounded-ID cursor, not the opaque list cursor.
	if !validOrganizationUpdateID(req.OrganizationID) || req.Limit < 1 || req.Limit > 100 || req.Cursor != "" && !validOrganizationUpdateID(req.Cursor) {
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
	// Preserve OrganizationGet's single-request HTTP/1 custody. Reject protocol
	// opt-ins before Clone initializes any caller-owned transport state.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	query := url.Values{"organizationID": {req.OrganizationID}, "limit": {strconv.FormatUint(uint64(req.Limit), 10)}}
	if req.Cursor != "" {
		query.Set("cursor", req.Cursor)
	}
	endpoint.Path, endpoint.RawQuery = "/v1/organization/team/list-mine", query.Encode()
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
