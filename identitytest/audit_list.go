package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// AuditListRequest selects one native recorded-time audit page. Client and
// Origin use PasswordLoginRequest's canonical verified loopback TLS profile.
// Session is an adopted original ordinary cookie for this exact origin; nil
// explicitly selects an anonymous request. The caller's Client.Jar is ignored.
// From and To are nonzero UTC instants in years 1..9999, ordered inclusively
// and at most 31 days apart. Limit is 1..500 without a default. Cursor is an
// optional opaque native continuation, copied unchanged without interpretation.
// The client must permit HTTP/1.1 without opting into HTTP/2. Do not mutate
// inputs or client configuration while the call or response is in use.
type AuditListRequest struct {
	Client  *http.Client
	Origin  string
	Session *SessionFixture
	From    time.Time
	To      time.Time
	Limit   uint32
	Cursor  string
}

// Format withholds session, client, time-range and cursor custody.
func (AuditListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AuditListRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and query data.
func (AuditListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "audit_list_serialization"}
}

// MarshalText denies implicit textual export of borrowed request data.
func (AuditListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "audit_list_serialization"}
}

// IdentitytestAuditList sends one bodyless GET /v1/audit/list with exactly
// from, to, limit and optional cursor, the exact Origin and only the selected
// original ordinary cookie. It is unavailable outside tests. It creates no
// authority, follows no redirects, retries no request and never adopts response
// cookies. Native authentication, policy, pagination and quota remain owned by
// the server; it neither interprets the cursor nor fetches another page.
//
// The original response is returned unread and untranslated, including denials,
// redirects and rate limits. Nil error means HTTP completed, not that access
// was granted. The caller must interpret it and promptly close its body. Never
// log or serialize the response: its Request retains the cookie and query.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO,
// purges helper-owned cookie copies and closes only cloned idle connections.
// It does not alter the caller's client/jar or sign out a server session.
// Errors contain fixed text or original context errors, never private IO data.
func IdentitytestAuditList(owner testing.TB, ctx context.Context, req AuditListRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "audit_list"}
	if !validAuditListTime(req.From) || !validAuditListTime(req.To) || req.From.After(req.To) || req.To.Sub(req.From) > 31*24*time.Hour || req.Limit < 1 || req.Limit > 500 || !validAuditListCursor(req.Cursor) {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// Like OrganizationActiveGet, reject protocol opt-ins before Clone can
	// initialize them on the caller's transport. Fresh HTTP/1 avoids stream retries.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	var cookie *http.Cookie
	var jar *CookieJar
	if req.Session != nil {
		cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *req.Session})
		if err != nil {
			return nil, err
		}
		jar = &cookies.Jar
		owner.Cleanup(jar.state.close)
		if !sameCookieOrigin(origin, jar.state.origin) || !isOriginalAuditReadCookie(jar.state.policy.Name) {
			jar.state.close()
			return nil, invalid
		}
		original := jar.Cookies(origin)
		if len(original) != 1 {
			jar.state.close()
			return nil, identity.ConflictError{}
		}
		cookie = original[0]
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
			if jar != nil {
				jar.state.close()
			}
		}
	}()
	origin.Path = "/v1/audit/list"
	query := url.Values{"from": {req.From.Format(time.RFC3339Nano)}, "to": {req.To.Format(time.RFC3339Nano)}, "limit": {strconv.FormatUint(uint64(req.Limit), 10)}}
	if req.Cursor != "" {
		query.Set("cursor", req.Cursor)
	}
	origin.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String(), nil)
	if err != nil {
		return nil, invalid
	}
	if cookie != nil {
		request.AddCookie(cookie)
	}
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

// Host-cookie attributes alone do not establish ordinary-session custody.
// Match the reserved profiles rejected by both native audit endpoints.
func isOriginalAuditReadCookie(name string) bool {
	return name != "__Host-identity-account-set" && !strings.HasPrefix(name, "__Host-identity-account-slot-") &&
		name != "__Host-identity_impersonation" && name != "__Host-identity_impersonation_csrf"
}

// These are the public wire bounds in http/session/audit_list.go, not native
// cursor decoding or policy. In particular a cursor may contain a period.
func validAuditListCursor(cursor string) bool {
	if len(cursor) > 1024 {
		return false
	}
	for i := range len(cursor) {
		c := cursor[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validAuditListTime(instant time.Time) bool {
	return !instant.IsZero() && instant.UTC().Year() >= 1 && instant.UTC().Year() <= 9999 && instant.Location() == time.UTC
}
