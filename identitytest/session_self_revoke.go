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
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SessionSelfRevokeRequest selects one owned ordinary session and its exact
// native version. Client and Origin use PasswordLoginRequest's canonical,
// verified loopback TLS profile. Session borrows the adopted original browser
// fixture at this exact origin; Client.Jar is never used. Impersonation and
// account-set cookie profiles cannot stand in for the original session.
//
// CSRF is the original session's current native stored-session synchronizer.
// SessionID and ExpectedVersion are selected from authorized native session
// discovery, not guessed or refreshed by this helper. ExpectedVersion is
// positive and below uint64's maximum, encoded as a canonical decimal JSON
// string as required by http/session.NewSelfRevokeOperation. No client command
// ID, request key, target-user override or alternate authentication is accepted.
// Inputs, fixture lifetime and client configuration must remain unchanged while
// this call or its response is in use.
type SessionSelfRevokeRequest struct {
	Client          *http.Client
	Origin          string
	Session         *SessionFixture
	CSRF            string
	SessionID       string
	ExpectedVersion uint64
}

// Format withholds synchronizer, target and borrowed credential custody.
func (SessionSelfRevokeRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SessionSelfRevokeRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (SessionSelfRevokeRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_self_revoke_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (SessionSelfRevokeRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_self_revoke_serialization"}
}

// IdentitytestSessionSelfRevoke sends exactly one POST /v1/session/revoke-one
// with sessionID and expectedVersion, original browser cookie, exact Origin and
// stored-session X-CSRF-Token. It is unavailable outside tests. It creates no
// proof, credential or command ID, reads no target state and performs no store
// access. The native server owns authentication, CSRF, ownership and version
// checks. Response cookie writes are ignored, never adopted as new custody.
//
// The original native response is returned unread and untouched, including
// denials, conflicts, rate limits, redirects and uncertain outcomes. Nil error
// means HTTP completed, not that revocation committed. The caller interprets
// the native result and promptly closes its body. A retained intentional repeat
// may return already-revoked without a new command. Errors establish neither
// mutation nor rollback. Only the caller chooses an intentional repeat; there
// is no redirect, helper retry or sent-body replay, and no cross-profile fallback.
// Never log or serialize the response: its Request retains original credential,
// synchronizer and target intent.
//
// Earlier context/client deadlines win over the shared eight-second helper
// bound, including response reads. Test cleanup closes the response, cancels IO,
// purges the helper-owned jar and closes only the cloned transport's idle
// connections, never the caller's client or server session. Errors contain only
// fixed text or original context errors, not transport details, URLs, credentials
// or response bodies.
func IdentitytestSessionSelfRevoke(owner testing.TB, ctx context.Context, req SessionSelfRevokeRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "session_self_revoke"}
	if req.Session == nil {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	body, err := sessionSelfRevokeBody(req)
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
	// Match NewSelfRevokeOperation's original-cookie profile exclusions. A
	// valid host-cookie fixture alone does not establish original authority.
	name := cookies.Jar.state.policy.Name
	if !sameCookieOrigin(origin, cookies.Jar.state.origin) || name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" || name == "__Host-identity-account-set" || strings.HasPrefix(name, "__Host-identity-account-slot-") {
		cookies.Jar.state.close()
		return nil, invalid
	}
	owner.Cleanup(cookies.Jar.state.close)
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = passwordVerificationJar{original: cookies.Jar}
	response, err := sendSessionSelfRevoke(owner, ctx, client, origin, req.CSRF, body)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

func sessionSelfRevokeBody(req SessionSelfRevokeRequest) ([]byte, error) {
	if !validSessionDeviceID(req.SessionID) || req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) {
		return nil, identity.InvalidInputError{Field: "session_self_revoke"}
	}
	body, err := json.Marshal(struct {
		SessionID       string `json:"sessionID"`
		ExpectedVersion string `json:"expectedVersion"`
	}{req.SessionID, strconv.FormatUint(req.ExpectedVersion, 10)})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "session_self_revoke"}
	}
	return body, nil
}

// Consumes the verified, cloned, bounded client without exposing a second
// configurable transport or original-credential channel on the public request.
func sendSessionSelfRevoke(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, csrf string, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/session/revoke-one", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "session_self_revoke"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	// The native repeat route has no transport key. An uncertain sent request
	// must not cause net/http to replay this mutation body automatically.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
