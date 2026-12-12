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

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// AdminSessionRevokeAllRequest selects one native administrator session-set
// revocation. Client and Origin use PasswordLoginRequest's canonical verified
// loopback TLS profile. Session must be a nonnil adopted original ordinary
// session fixture for that exact origin, not an impersonation child. Client.Jar
// is neither consulted nor updated. The fixture and client configuration must
// remain live and unmodified while the request and response are in use.
//
// TargetSubjectID is the explicit target, sent unchanged as userID. CSRF is the
// original session's current native synchronizer. Neither establishes actor
// authority: authentication, target permission, quota and mutation remain native
// server responsibilities. There is no request key, expected version, alternate
// credential, actor override or cross-owner cascade selection.
type AdminSessionRevokeAllRequest struct {
	Client          *http.Client
	Origin          string
	Session         *SessionFixture
	TargetSubjectID identity.SubjectID
	CSRF            string
}

// Format withholds original client, fixture, target and synchronizer custody.
func (AdminSessionRevokeAllRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AdminSessionRevokeAllRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and private intent.
func (AdminSessionRevokeAllRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "admin_session_revoke_all_serialization"}
}

// MarshalText denies implicit textual export of borrowed credential custody.
func (AdminSessionRevokeAllRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "admin_session_revoke_all_serialization"}
}

// IdentitytestAdminSessionRevokeAll sends exactly one query-free
// POST /v1/admin/session-revoke-all containing only userID, with the original
// ordinary cookie, exact Origin and supplied CSRF header. It is unavailable
// outside tests. It never follows redirects, makes the body replayable, retries,
// reads current state, replaces credentials or adopts response cookies.
//
// The original response is returned unread and untouched, including a confirmed
// zero count with a new subject version, denials, rate limits and uncertain
// failures. Nil error means HTTP completed, not that revocation committed or
// that repeating an uncertain operation is safe. Every admitted repeat can
// advance the subject version even when no sessions remain. The caller must
// interpret the native result and promptly close its body. Never log or
// serialize the response: its Request retains credentials and target intent.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, purges the
// helper-owned cookie copy, cancels remaining IO and closes only cloned idle
// connections, not the caller's client/jar or server session. Errors disclose
// only fixed text or original context failures, never transport details, URLs,
// credentials or response bodies.
func IdentitytestAdminSessionRevokeAll(owner testing.TB, ctx context.Context, req AdminSessionRevokeAllRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "admin_session_revoke_all"}
	// The native strict userID decoder uses the same bounded visible identifier
	// as the committed inventory helper (http/session/admin_session_list.go).
	if req.Session == nil || !validSessionDeviceID(string(req.TargetSubjectID)) {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *req.Session})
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
	body, err := json.Marshal(struct {
		UserID identity.SubjectID `json:"userID"`
	}{UserID: req.TargetSubjectID})
	if err != nil {
		jar.state.close()
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	handedOff := false
	defer func() {
		if !handedOff {
			cancel()
			client.Transport.(*http.Transport).CloseIdleConnections()
			jar.state.close()
		}
	}()
	// Select the one live original cookie now, without consulting the caller's
	// potentially newer jar or re-evaluating expiry after native admission.
	original := jar.Cookies(origin)
	if len(original) != 1 {
		return nil, identity.ConflictError{}
	}
	response, err := sendAdminSessionRevokeAll(owner, ctx, client, origin, req.CSRF, *original[0], body)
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

// The only caller supplies the verified cloned client and original cookie;
// this seam exposes no additional public credential or transport profile.
func sendAdminSessionRevokeAll(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, csrf string, cookie http.Cookie, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/admin/session-revoke-all", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "admin_session_revoke_all"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&cookie)
	// This native repeat has no replay key. An uncertain sent POST must never
	// be replayed automatically (http/session/admin_session_revoke_all.go).
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
