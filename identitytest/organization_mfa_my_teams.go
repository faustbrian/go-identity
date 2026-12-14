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

// OrganizationMFAMyTeamsRequest selects one organization's current-self team
// page through the native completed-password/MFA cookie profile. Client and
// Origin use OrganizationMFASelfListRequest's canonical verified loopback TLS
// profile, restricted to HTTP/1. Session is the original adopted ordinary cookie
// for that exact origin; nil explicitly selects an anonymous denial probe. The
// caller's Client.Jar is never used.
//
// OrganizationID and Limit are required; Limit is 1..100, never a default.
// Cursor is the original native exclusive team ID, not an opaque organization
// list continuation. OrganizationID and nonempty Cursor retain the native
// 1..128-byte UTF-8 bounded-ID shape, excluding ASCII whitespace/controls and
// DEL, without trimming or normalization. Empty Cursor omits the query field.
// No user, tenant, team, role, membership or active-organization override is
// accepted. Only the server determines completed password/MFA, current session,
// membership and exact operation authority. A fixture/cursor grants none.
// Do not mutate inputs or client configuration during the request/response read.
type OrganizationMFAMyTeamsRequest struct {
	Client         *http.Client
	Origin         string
	Session        *SessionFixture
	OrganizationID string
	Limit          uint16
	Cursor         string
}

// Format withholds session, organization, continuation and client custody.
func (OrganizationMFAMyTeamsRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationMFAMyTeamsRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed credentials and selection.
func (OrganizationMFAMyTeamsRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_mfa_my_teams_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (OrganizationMFAMyTeamsRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_mfa_my_teams_serialization"}
}

// IdentitytestOrganizationMFAMyTeams sends one bodyless
// GET /v1/organization/team/list-mine with the original escaped organizationID,
// required canonical limit, optional original team-ID cursor and original
// adopted cookie, or no credentials when Session is nil. It is unavailable
// outside tests. It adds no bearer, Origin header, CSRF, idempotency metadata or
// subject override. It never uses the caller's jar, adopts response cookies,
// refreshes the session, follows redirects, traverses pagination, selects an
// active organization or automatically retries. IdentitytestOrganizationMyTeams
// remains the separate unchanged bearer profile.
//
// The original verified HTTPS response is returned unread and untranslated,
// including empty pages, continuations, denials and redirects. A nil error means
// HTTP completed, not that a page was authorized. Pages are live native reads,
// not a held snapshot; a continuation grants no authority. The caller must
// interpret the native response and promptly close its body. Never log or
// serialize the response: its Request retains cookie, scope and continuation.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, purges helper-owned
// cookie copies, cancels remaining IO and closes only cloned idle connections.
// It never changes caller-owned client/jar configuration or revokes the native
// session. Errors omit URLs, credentials, IDs, response and transport details.
func IdentitytestOrganizationMFAMyTeams(owner testing.TB, ctx context.Context, req OrganizationMFAMyTeamsRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_mfa_my_teams"}
	// The native cookie ListMyTeams query reuses team_membership.go's
	// decodeTeamQuery, not the opaque organization self-list cursor contract.
	if !validOrganizationUpdateID(req.OrganizationID) || req.Limit < 1 || req.Limit > 100 || req.Cursor != "" && !validOrganizationUpdateID(req.Cursor) {
		return nil, invalid
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// Preserve the sibling cookie helper's HTTP/1-only profile, rejecting opt-ins
	// before Clone can initialize caller-owned transport state.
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
	query := url.Values{"organizationID": {req.OrganizationID}, "limit": {strconv.FormatUint(uint64(req.Limit), 10)}}
	if req.Cursor != "" {
		query.Set("cursor", req.Cursor)
	}
	endpoint.Path, endpoint.RawQuery = "/v1/organization/team/list-mine", query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, invalid
	}
	if jar.state != nil {
		// Like the sibling cookie reader, select before IO: expiry after native
		// completion must not discard the original server response.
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
