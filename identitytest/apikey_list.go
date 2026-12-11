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

// APIKeyListRequest selects one page of the original bearer's personal API-key
// metadata. Client, Origin and Bearer follow APIKeyGetRequest's verified
// canonical loopback TLS profile, cloned configuration and cookie isolation.
// Do not mutate client configuration while the helper or response is in use.
// Limit is mandatory, from 1 through 200. Cursor is absent when empty; otherwise
// it is an original server continuation of at most 512 ASCII letters, digits,
// underscores or hyphens, preserved without decoding or normalization. No
// configuration filter, organization, actor or alternate authority is selected.
// Current server authentication and policy authorize every page independently.
type APIKeyListRequest struct {
	Client *http.Client
	Origin string
	Bearer string
	Limit  uint16
	Cursor string
}

// Format omits the original bearer, cursor and fixture data.
func (APIKeyListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.APIKeyListRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (APIKeyListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_list_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (APIKeyListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_list_serialization"}
}

// IdentitytestAPIKeyList sends one bodyless GET to /v1/apikey/list with only the
// required native limit, optional opaque cursor and original owner bearer. It
// is unavailable outside tests. It never follows pagination, issues authority,
// uses cookies, CSRF, redirects, alternate routes or automatic retries.
// Metadata includes expired or revoked records, not credential usability or
// fresh sensitive-change authority. Pages are a live view, not a held snapshot.
// A nil error means only HTTP completed, not that the server authorized a page.
//
// The original response is returned unread and untouched, including denials
// and redirects. The caller must promptly close its body and interpret native
// results. Never log or serialize the response: its Request retains the bearer
// and cursor. Parallel calls own independent IO and cloned-transport cleanup.
// Test cleanup closes the body, cancels remaining IO and closes only owned idle
// connections. Earlier context/client deadlines win over the eight-second bound,
// which also covers response reads. Errors contain only fixed text or original
// context errors, never transport details, URLs, credentials or body contents.
func IdentitytestAPIKeyList(owner testing.TB, ctx context.Context, req APIKeyListRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "apikey_list"}
	if req.Limit < 1 || req.Limit > 200 || !validAPIKeyListCursor(req.Cursor) {
		return nil, invalid
	}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	query := url.Values{"limit": {strconv.FormatUint(uint64(req.Limit), 10)}}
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

func validAPIKeyListCursor(cursor string) bool {
	// Match http/apikey.metadataCursor's wire shape without importing the
	// production API-key module; the empty value omits the optional query.
	if len(cursor) > 512 {
		return false
	}
	for i := range len(cursor) {
		b := cursor[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}
