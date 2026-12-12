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

// OrganizationAPIKeyGetRequest selects one existing organization-owned API
// key's stored metadata. Client and Origin follow APIKeyGetRequest's verified
// canonical loopback TLS profile, cloned configuration and cookie isolation.
// Do not mutate client configuration while the helper or response is in use.
// Bearer is the original caller's native session token, without the Bearer
// prefix. OrganizationID and KeyID are mandatory original 1..128-byte UTF-8
// native IDs without ASCII whitespace, controls or DEL; punctuation is
// preserved, not interpreted. The exact organization is never inferred from
// the caller or key. No actor, configuration or alternate authority is selected.
// Current server authentication, membership and policy authorize every read.
type OrganizationAPIKeyGetRequest struct {
	Client         *http.Client
	Origin         string
	Bearer         string
	OrganizationID string
	KeyID          string
}

// Format omits the original bearer and fixture data.
func (OrganizationAPIKeyGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationAPIKeyGetRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (OrganizationAPIKeyGetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_apikey_get_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (OrganizationAPIKeyGetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_apikey_get_serialization"}
}

// IdentitytestOrganizationAPIKeyGet sends one bodyless GET to /v1/apikey/get
// with only the exact escaped organizationID, keyID and original session
// bearer. It is unavailable outside tests. It never issues authority, uses
// cookies, CSRF, redirects, alternate routes or automatic retries. Stored
// metadata may include expired or revoked keys; a successful read does not
// establish credential usability, ownership by the caller or fresh sensitive-
// change authority. A nil error means only HTTP completed, not authorization.
//
// The original response is returned unread and untouched, including denials
// and redirects. The caller must promptly close its body and interpret native
// results. Never log or serialize the response: its Request retains the bearer
// and fixture IDs. Parallel calls own independent IO and cloned-transport
// cleanup. Test cleanup closes the body, cancels remaining IO and closes only
// owned idle connections. Earlier context/client deadlines win over the eight-
// second bound, which also covers response reads. Errors contain only fixed
// text or original context errors, never transport details, URLs, credentials
// or body contents.
func IdentitytestOrganizationAPIKeyGet(owner testing.TB, ctx context.Context, req OrganizationAPIKeyGetRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_apikey_get"}
	// Native apikey.GetRequest uses the same opaque bounded shape for its
	// organization and key IDs as the existing organization-update consumer.
	if !validOrganizationUpdateID(req.OrganizationID) || !validOrganizationUpdateID(req.KeyID) {
		return nil, invalid
	}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	query := url.Values{"organizationID": {req.OrganizationID}, "keyID": {req.KeyID}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/apikey/get?"+query.Encode(), nil)
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Authorization", "Bearer "+req.Bearer)
	response, err := client.Do(request)
	if err != nil {
		err = passwordLoginError(ctx)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

// OrganizationAPIKeyListRequest selects one page of an exact organization's
// API-key metadata. Client, Origin and Bearer follow OrganizationAPIKeyGetRequest;
// do not mutate client configuration while the helper or response is in use.
// OrganizationID is mandatory and follows that request's original native ID
// shape. Limit is mandatory, from 1 through 200. Cursor is absent when empty;
// otherwise it is an original server continuation of at most 512 ASCII letters,
// digits, underscores or hyphens, preserved without decoding or normalization.
// No key ID, configuration filter, inferred organization, actor or alternate
// authority is selected. Current server authentication, membership and policy
// authorize every page independently.
type OrganizationAPIKeyListRequest struct {
	Client         *http.Client
	Origin         string
	Bearer         string
	OrganizationID string
	Limit          uint16
	Cursor         string
}

// Format omits the original bearer, cursor and fixture data.
func (OrganizationAPIKeyListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationAPIKeyListRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (OrganizationAPIKeyListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_apikey_list_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (OrganizationAPIKeyListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_apikey_list_serialization"}
}

// IdentitytestOrganizationAPIKeyList sends one bodyless GET to /v1/apikey/list
// with only the exact organizationID, required native limit, optional opaque
// cursor and original session bearer. It is unavailable outside tests. It never
// follows pagination, issues authority, uses cookies, CSRF, redirects, alternate
// routes or automatic retries. Metadata may include expired or revoked keys,
// not credential usability or fresh sensitive-change authority. Pages are a
// live view, not a held snapshot. A nil error means only HTTP completed, not
// that the server authorized a page.
//
// The original response is returned unread and untouched, including denials
// and redirects. The caller must promptly close its body and interpret native
// results. Never log or serialize the response: its Request retains the bearer,
// organization ID and cursor. Parallel calls own independent IO and cloned-
// transport cleanup. Test cleanup closes the body, cancels remaining IO and
// closes only owned idle connections. Earlier context/client deadlines win over
// the eight-second bound, which also covers response reads. Errors contain only
// fixed text or original context errors, never transport details, URLs,
// credentials or body contents.
func IdentitytestOrganizationAPIKeyList(owner testing.TB, ctx context.Context, req OrganizationAPIKeyListRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_apikey_list"}
	if !validOrganizationUpdateID(req.OrganizationID) || req.Limit < 1 || req.Limit > 200 || !validAPIKeyListCursor(req.Cursor) {
		return nil, invalid
	}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	query := url.Values{"organizationID": {req.OrganizationID}, "limit": {strconv.FormatUint(uint64(req.Limit), 10)}}
	if req.Cursor != "" {
		query.Set("cursor", req.Cursor)
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/apikey/list?"+query.Encode(), nil)
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Authorization", "Bearer "+req.Bearer)
	response, err := client.Do(request)
	if err != nil {
		err = passwordLoginError(ctx)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
