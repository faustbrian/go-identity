package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// AdminUserBanRequest selects one keyed native administrator ban. Client and
// Origin use PasswordLoginRequest's canonical verified loopback TLS profile.
// Session is a nonnil original ordinary SessionFixture for that exact origin,
// never an impersonation child. Client.Jar is neither consulted nor updated.
// CSRF is the original session's current native synchronizer. The native server
// owns authentication, exact permission, quota, reason policy and admission.
//
// UserID and RequestKey are original intent, never trimmed or normalized. The
// key is 1..256 HTTP-token bytes. Reason is a 1..512-byte UTF-8 code without
// whitespace or controls, not arbitrary prose. ExpiresAt is nil for indefinite
// ban or an explicit nonzero UTC instant in years 1..9999 with microsecond
// precision. It is never rounded or converted to another timezone. Native
// policy alone decides whether that expiry is admissible. There is no expected
// version input. Preserve the same intent and key for any intentional retry;
// do not mutate inputs, fixture lifetime or client configuration during use.
type AdminUserBanRequest struct {
	Client     *http.Client
	Origin     string
	Session    *SessionFixture
	CSRF       string
	RequestKey string
	UserID     identity.UserID
	Reason     string
	ExpiresAt  *time.Time
}

// Format withholds original credentials and private ban intent.
func (AdminUserBanRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AdminUserBanRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (AdminUserBanRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "admin_user_ban_serialization"}
}

// MarshalText denies implicit text and map-key credential export.
func (AdminUserBanRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "admin_user_ban_serialization"}
}

// AdminUserUnbanRequest selects one keyed exact-version native administrator
// unban. Client, Origin, Session, CSRF and RequestKey follow AdminUserBanRequest's
// verified loopback and original ordinary-cookie custody. ExpectedVersion is
// the exact positive native version with room for its single successor. UserID,
// version and key must remain unchanged for any intentional original-key retry,
// not rebuilt from a newer read. No ban reason or expiry can be supplied.
// Native unban does not revive credentials revoked by a prior status change.
type AdminUserUnbanRequest struct {
	Client          *http.Client
	Origin          string
	Session         *SessionFixture
	CSRF            string
	RequestKey      string
	UserID          identity.UserID
	ExpectedVersion uint64
}

// Format withholds original credentials and private unban intent.
func (AdminUserUnbanRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AdminUserUnbanRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (AdminUserUnbanRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "admin_user_unban_serialization"}
}

// MarshalText denies implicit text and map-key credential export.
func (AdminUserUnbanRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "admin_user_unban_serialization"}
}

// IdentitytestAdminUserBan sends one POST /v1/admin/user-ban with only userID,
// reason and optional expiresAt, using the original ordinary cookie and exact
// Origin/CSRF/key headers. It is unavailable outside tests. It never follows
// redirects, automatically retries, reads target state or adopts response
// cookies. Its sent body is nonreplayable despite the required key.
//
// The original response is returned unread and untouched, including pending
// cascade admission, original-key results, denials and uncertain commits. Nil
// error means HTTP completed, not that ban committed or cleanup finished. The
// caller must interpret native results, preserve uncertainty and promptly close
// the body. Never log the response: its Request retains credentials and intent.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, purges helper-owned
// cookie copies, cancels remaining IO and closes only cloned idle connections,
// not the caller's client/jar or server session. Errors disclose only fixed text
// or original context failures, never URLs, credentials or response data.
func IdentitytestAdminUserBan(owner testing.TB, ctx context.Context, req AdminUserBanRequest) (*http.Response, error) {
	if err := validateAdminUserStatusCall(owner, ctx); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "admin_user_ban"}
	if !validAdminUserStatusID(req.UserID) || len(req.Reason) < 1 || len(req.Reason) > 512 || !utf8.ValidString(req.Reason) {
		return nil, invalid
	}
	// Match http/session/admin_user_status.go's reason-code profile rather
	// than accepting prose or normalizing the original keyed reason.
	for _, r := range req.Reason {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return nil, invalid
		}
	}
	if req.ExpiresAt != nil {
		expires := *req.ExpiresAt
		req.ExpiresAt = &expires
		_, offset := expires.Zone()
		// The native route accepts only explicit UTC microsecond instants.
		// Reject lossy precision and timezone conversion before serialization.
		if expires.IsZero() || expires.UTC().Year() < 1 || expires.UTC().Year() > 9999 || expires.Nanosecond()%1000 != 0 || offset != 0 {
			return nil, invalid
		}
	}
	body, err := json.Marshal(struct {
		UserID    identity.UserID `json:"userID"`
		Reason    string          `json:"reason"`
		ExpiresAt *time.Time      `json:"expiresAt,omitempty"`
	}{req.UserID, req.Reason, req.ExpiresAt})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return postAdminUserStatus(owner, ctx, adminUserStatusCustody{req.Client, req.Origin, req.Session, req.CSRF, req.RequestKey}, "/v1/admin/user-ban", body)
}

// IdentitytestAdminUserUnban sends one POST /v1/admin/user-unban containing only
// userID and the exact expectedVersion. It shares IdentitytestAdminUserBan's
// original-cookie/Origin/CSRF/key custody, unread native response, error,
// deadline and cleanup contracts. It never supplies reason/expiry, refreshes
// authority, revives revoked credentials or retries automatically. A committed
// response confirms native status/pending-cascade admission, not owner cleanup.
func IdentitytestAdminUserUnban(owner testing.TB, ctx context.Context, req AdminUserUnbanRequest) (*http.Response, error) {
	if err := validateAdminUserStatusCall(owner, ctx); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "admin_user_unban"}
	if !validAdminUserStatusID(req.UserID) || req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		UserID          identity.UserID `json:"userID"`
		ExpectedVersion uint64          `json:"expectedVersion"`
	}{req.UserID, req.ExpectedVersion})
	if err != nil {
		return nil, invalid
	}
	return postAdminUserStatus(owner, ctx, adminUserStatusCustody{req.Client, req.Origin, req.Session, req.CSRF, req.RequestKey}, "/v1/admin/user-unban", body)
}

func validateAdminUserStatusCall(owner testing.TB, ctx context.Context) error {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return identity.InvalidInputError{Field: "context"}
	}
	return ctx.Err()
}

func validAdminUserStatusID(id identity.UserID) bool {
	// Native adminStatusID validates the directory shape, not SubjectID's
	// narrower canonical encoding or the session-list visible-ASCII profile.
	return (identity.User{ID: id, TenantID: "structural", Status: identity.StatusActive, Version: 1}).Validate("structural") == nil
}

type adminUserStatusCustody struct {
	client     *http.Client
	origin     string
	session    *SessionFixture
	csrf       string
	requestKey string
}

func postAdminUserStatus(owner testing.TB, ctx context.Context, input adminUserStatusCustody, path string, body []byte) (*http.Response, error) {
	invalid := identity.InvalidInputError{Field: "admin_user_status"}
	if input.session == nil {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(input.csrf); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(input.requestKey)); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(input.client, input.origin)
	if err != nil {
		return nil, invalid
	}
	cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *input.session})
	if err != nil {
		return nil, err
	}
	jar := cookies.Jar
	owner.Cleanup(jar.state.close)
	name := jar.state.policy.Name
	if !sameCookieOrigin(origin, jar.state.origin) || name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" {
		jar.state.close()
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, input.client, transport)
	client.Jar = nil
	handedOff := false
	defer func() {
		if !handedOff {
			cancel()
			client.Transport.(*http.Transport).CloseIdleConnections()
			jar.state.close()
		}
	}()
	original := jar.Cookies(origin)
	if len(original) != 1 {
		return nil, identity.ConflictError{}
	}
	response, err := sendAdminUserStatus(owner, ctx, client, origin, path, input.csrf, input.requestKey, *original[0], body)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	handedOff = true
	return response, nil
}

// Only the two typed helpers select a fixed native path and closed JSON body;
// callers receive no public transport, route or credential-extension seam.
func sendAdminUserStatus(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, path, csrf, key string, cookie http.Cookie, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "admin_user_status"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Idempotency-Key", key)
	request.AddCookie(&cookie)
	// Preserve native original-key coordination, never net/http replay after
	// uncertain sent IO. Only the caller chooses an intentional retry.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
