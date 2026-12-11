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

// AdminSessionInventoryRequest selects one administrator session-list page.
// Client and Origin use PasswordLoginRequest's canonical verified loopback TLS
// profile. Session is an adopted original ordinary browser session, not an
// impersonation child; nil selects an anonymous denial probe. Client.Jar is
// never used. A nonnil fixture must belong to this exact origin and remain live
// while the request and response are in use.
//
// TargetSubjectID is the explicit target, never an actor or tenant override.
// Limit is 1..100 without a default. Cursor is the opaque native continuation,
// copied unchanged; the native server owns its scope and validity. Do not mutate
// inputs or client configuration concurrently with the call or response reads.
type AdminSessionInventoryRequest struct {
	Client          *http.Client
	Origin          string
	Session         *SessionFixture
	TargetSubjectID identity.SubjectID
	Limit           uint16
	Cursor          string
}

// Format withholds original client, fixture, target and cursor custody.
func (AdminSessionInventoryRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AdminSessionInventoryRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (AdminSessionInventoryRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "admin_session_inventory_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (AdminSessionInventoryRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "admin_session_inventory_serialization"}
}

// IdentitytestAdminSessionInventory sends exactly one bodyless
// GET /v1/admin/session-list with targetSubjectID, limit and optional cursor.
// It uses only the selected original ordinary cookie and exact Origin, without
// CSRF, idempotency, bearer, actor or tenant inputs. It is unavailable outside
// tests. Native authentication, target permission and quota remain authoritative;
// this helper does not establish authorization or fetch a subsequent page.
//
// The native response is returned unread and untouched, including denials,
// redirects and rate limits. Nil error means HTTP completed, not that access
// was granted. The caller must interpret the result and promptly close its body.
// Never log or serialize the response: its Request retains the original cookie,
// target and cursor. Response cookie writes are ignored, never adopted.
//
// Earlier context/client deadlines win over the shared eight-second helper
// bound, including response reads. Test cleanup closes the response, cancels IO,
// purges the helper-owned jar and closes only the cloned transport's idle
// connections, not the caller's client or server session. Redirects and helper
// retries are disabled. Errors contain only fixed text or original context
// errors, never transport details, URLs, credentials or response bodies.
func IdentitytestAdminSessionInventory(owner testing.TB, ctx context.Context, req AdminSessionInventoryRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "admin_session_inventory"}
	// These are the visible identifier and opaque cursor wire shapes shared
	// by http/session/admin_session_list.go and the self-device inventory.
	if !validSessionDeviceID(string(req.TargetSubjectID)) || req.Limit < 1 || req.Limit > 100 || !validSessionDeviceCursor(req.Cursor) {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	var jar http.CookieJar
	if req.Session != nil {
		cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *req.Session})
		if err != nil {
			return nil, err
		}
		// Match NewAdminSessionListFeature's original-cookie selection;
		// SessionFixture alone validates host-cookie attributes, not authority.
		name := cookies.Jar.state.policy.Name
		if !sameCookieOrigin(origin, cookies.Jar.state.origin) || name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" {
			cookies.Jar.state.close()
			return nil, invalid
		}
		owner.Cleanup(cookies.Jar.state.close)
		jar = passwordVerificationJar{original: cookies.Jar}
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = jar
	response, err := sendAdminSessionInventory(owner, ctx, client, origin, req)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

// Consumes the verified, cloned, bounded client without exposing a second
// configurable transport or credential channel on the public request.
func sendAdminSessionInventory(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, input AdminSessionInventoryRequest) (*http.Response, error) {
	target := *origin
	target.Path = "/v1/admin/session-list"
	query := url.Values{"targetSubjectID": {string(input.TargetSubjectID)}, "limit": {strconv.Itoa(int(input.Limit))}}
	if input.Cursor != "" {
		query.Set("cursor", input.Cursor)
	}
	target.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "admin_session_inventory"}
	}
	request.Header.Set("Origin", origin.String())
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
