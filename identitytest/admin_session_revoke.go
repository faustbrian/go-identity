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

// AdminSessionRevokeRequest selects one native administrator session revoke.
// Client and Origin use PasswordLoginRequest's canonical verified loopback TLS
// profile. Session must be an adopted original ordinary browser session at this
// exact origin, not an impersonation child. Client.Jar is never used. The native
// server still owns current MFA authentication and exact target authorization;
// adopting a fixture does not establish either.
//
// CSRF is the original session's current native stored-session synchronizer.
// TargetSubjectID and SessionID select the exact intended target. This native
// repeat route has no fresh-proof ID, request key or caller-selected version:
// http/session/admin_session_revoke.go accepts only userID and sessionID in JSON
// and forbids Idempotency-Key. The positive successor version is response-only.
// Inputs, fixture lifetime and client configuration must remain unchanged while
// this call or its response is in use.
type AdminSessionRevokeRequest struct {
	Client          *http.Client
	Origin          string
	Session         *SessionFixture
	CSRF            string
	TargetSubjectID identity.SubjectID
	SessionID       string
}

// Format withholds synchronizer, target and original client/fixture custody.
func (AdminSessionRevokeRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AdminSessionRevokeRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (AdminSessionRevokeRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "admin_session_revoke_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (AdminSessionRevokeRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "admin_session_revoke_serialization"}
}

// IdentitytestAdminSessionRevoke sends one POST /v1/admin/session-revoke with
// exactly userID and sessionID, the original ordinary cookie, exact Origin and
// original stored-session X-CSRF-Token. It is unavailable outside tests. It
// creates no proof, credential, alternate authority or idempotency key and does
// not read target state or select a version. Response cookie writes are ignored.
//
// The original native response is returned unread and untouched, including
// denials, rate limits, redirects and uncertain outcomes. Nil error means HTTP
// completed, not that revocation committed. The caller must interpret the native
// result and promptly close its body. A successful native repeat can be a
// non-disclosing no-op; an error proves neither revocation nor rollback. Only
// the caller chooses an intentional repeat. No redirect, helper retry or sent
// body replay is enabled. Never log or serialize the response: its Request
// retains the original cookie, synchronizer and private target intent.
//
// Earlier context/client deadlines win over the shared eight-second helper
// bound, including response reads. Test cleanup closes the response, cancels IO,
// purges the helper-owned jar and closes only the cloned transport's idle
// connections, not the caller's client or server session. Errors contain only
// fixed text or original context errors, never transport details, URLs,
// credentials or response bodies.
func IdentitytestAdminSessionRevoke(owner testing.TB, ctx context.Context, req AdminSessionRevokeRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "admin_session_revoke"}
	if req.Session == nil {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	body, err := adminSessionRevokeBody(req)
	if err != nil {
		return nil, err
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *req.Session})
	if err != nil {
		return nil, err
	}
	// Match NewAdminSessionRevokeFeature's original-cookie selection rather
	// than treating every valid host-cookie fixture as original authority.
	name := cookies.Jar.state.policy.Name
	if !sameCookieOrigin(origin, cookies.Jar.state.origin) || name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" {
		cookies.Jar.state.close()
		return nil, invalid
	}
	owner.Cleanup(cookies.Jar.state.close)
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = passwordVerificationJar{original: cookies.Jar}
	response, err := sendAdminSessionRevoke(owner, ctx, client, origin, req.CSRF, body)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

func adminSessionRevokeBody(req AdminSessionRevokeRequest) ([]byte, error) {
	if !validSessionDeviceID(string(req.TargetSubjectID)) || !validSessionDeviceID(req.SessionID) {
		return nil, identity.InvalidInputError{Field: "admin_session_revoke"}
	}
	// These are the complete closed JSON fields in the native repeat route,
	// not a keyed command or an optimistic version-update envelope.
	body, err := json.Marshal(struct {
		UserID    identity.SubjectID `json:"userID"`
		SessionID string             `json:"sessionID"`
	}{req.TargetSubjectID, req.SessionID})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "admin_session_revoke"}
	}
	return body, nil
}

// Consumes the verified, cloned, bounded client without exposing a second
// configurable transport or original-credential channel on the public request.
func sendAdminSessionRevoke(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, csrf string, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/admin/session-revoke", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "admin_session_revoke"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	// The native repeat operation has no transport key. Uncertain sent IO
	// must not cause net/http to replay this mutation's body automatically.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
