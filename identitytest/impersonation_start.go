package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// ImpersonationStartRequest selects the already-published Reference
// independently approved-grant Start profile, not approval-free Direct Start.
// Client and Origin use PasswordLoginRequest's canonical verified loopback TLS
// profile. Client.Jar must be the caller's original browser jar supporting the
// ordinary parent cookie and separate native child cookie pair, such as a
// standard net/http/cookiejar.Jar. IdentitytestCookies' single-ordinary-cookie
// CookieJar is incompatible and is rejected, including its pointer form. CSRF
// is the parent's original stored synchronizer, never the child synchronizer.
// GrantID is an existing approved grant's canonical
// command ID. The native server owns current authentication, freshness,
// independent approval, exact grant authorization and all lifecycle effects.
// Validation here establishes encoding, not any of that authority.
//
// RequestKey is the caller's existing 1..256-byte HTTP-token key. Retain the
// same original browser, CSRF, grant and key after uncertain IO. Do not mutate
// inputs/client configuration or share the jar with a concurrent session
// dialog while this request or response is in use.
type ImpersonationStartRequest struct {
	Client     *http.Client
	Origin     string
	CSRF       string
	GrantID    string
	RequestKey string
}

// Format withholds original browser custody, synchronizer, grant and key.
func (ImpersonationStartRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.ImpersonationStartRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (ImpersonationStartRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "impersonation_start_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (ImpersonationStartRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "impersonation_start_serialization"}
}

// IdentitytestImpersonationStart sends one POST /v1/impersonation/start with
// exactly grantID and expectedVersion:2, the original browser jar, exact Origin,
// parent X-CSRF-Token and unchanged caller Idempotency-Key. It is unavailable
// outside tests. It creates no grant, approval, key, proof or authentication;
// it never changes roles, enables Direct Start, follows redirects, automatically
// retries or makes the sent body replayable.
//
// The original native response is returned unread and untouched, including
// denials, rate limits, redirects and uncertain outcomes. Nil error means HTTP
// completed, not that Start committed or a child credential was issued. Only
// the caller interprets disposition and chooses an intentional repeat. The
// native exact-key repeat may return metadata without a second child pair.
// Response cookies follow the supplied jar's own policy, preserving distinct
// parent and child custody rather than substituting either for the other.
// The caller must promptly close the body and never log or serialize the
// response: its Request retains original browser credentials, CSRF and key.
//
// Earlier context/client deadlines win over the shared eight-second helper
// bound, including body reads. Each call owns a cloned transport and independent
// IO. Test cleanup closes the response, cancels remaining IO and closes only
// owned idle connections; it never signs out or changes native state. Errors
// contain fixed text or original context errors, never transport details,
// URLs, credentials or response bodies.
func IdentitytestImpersonationStart(owner testing.TB, ctx context.Context, req ImpersonationStartRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "impersonation_start"}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	if req.Client.Jar == nil || (reflect.ValueOf(req.Client.Jar).Kind() == reflect.Pointer && reflect.ValueOf(req.Client.Jar).IsNil()) {
		return nil, invalid
	}
	// CookieJar's selected single-ordinary-cookie profile purges itself on
	// native Start's child pair (session_cookie.go); a keyed repeat cannot
	// redeliver that committed pair (http/impersonation/start.go).
	switch req.Client.Jar.(type) {
	case CookieJar, *CookieJar:
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(req.GrantID); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	// http/impersonation/start.go and wire.go select approved version 2 for
	// this Reference profile. No target/reason/scope fields opt into Direct Start.
	body, err := json.Marshal(struct {
		GrantID         string `json:"grantID"`
		ExpectedVersion uint64 `json:"expectedVersion"`
	}{GrantID: req.GrantID, ExpectedVersion: 2})
	if err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/impersonation/start", bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", req.CSRF)
	request.Header.Set("Idempotency-Key", req.RequestKey)
	// The native key coordinates explicit repeats, not net/http replay after
	// uncertain IO. Preserve the caller's decision even when a key is supplied.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		err = passwordLoginError(ctx)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
