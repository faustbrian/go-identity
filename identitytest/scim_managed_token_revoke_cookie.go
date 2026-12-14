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

// SCIMManagedTokenRevokeCookieRequest selects one named managed SCIM token for
// native browser withdrawal. Client and Origin use PasswordLoginRequest's
// physical verified-loopback HTTPS profile, restricted to HTTP/1.
// ReferenceOrigin is explicitly that same Origin or the fixture's configured
// exact HTTPS DNS origin, used only for HTTP Host and Origin. Session is the
// original adopted ordinary administrator cookie for the physical Origin.
// Client.Jar is neither consulted nor updated. CSRF is the caller's stored
// native synchronizer for that original session, never issued or renewed here.
//
// ConnectionID and TokenID are the exact original canonical nonzero 128-bit
// managed identities; ExpectedVersion is the positive incrementable native
// connection revision. Preserve those fields and original session across an
// intentional repeat, not a newer discovery/read. No bearer, key or command
// selector exists. Native fresh org:scim-credentials, stored synchronizer
// validation and durable same-command recovery remain authoritative. Input
// validation grants no administrator or token-withdrawal authority. Do not
// mutate inputs, fixture or client configuration during a call/response read.
type SCIMManagedTokenRevokeCookieRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	Session         SessionFixture
	CSRF            string
	ConnectionID    string
	TokenID         string
	ExpectedVersion uint64
}

// Format withholds original browser custody and named token selection.
func (SCIMManagedTokenRevokeCookieRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SCIMManagedTokenRevokeCookieRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (SCIMManagedTokenRevokeCookieRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_token_revoke_cookie_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (SCIMManagedTokenRevokeCookieRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_token_revoke_cookie_serialization"}
}

// IdentitytestSCIMManagedTokenRevokeCookie sends one POST
// /v1/scim/connection-token-revoke with JSON containing only connectionID,
// expectedVersion and tokenID, the original adopted cookie, exact Origin and
// stored CSRF. It is unavailable outside tests. It sends no Authorization or
// Idempotency-Key, follows no redirect, retries no request and performs no token
// discovery, credential replacement, connection deletion or fallback. Response
// cookies and synchronizers are never adopted.
//
// The original verified response is returned unread and untranslated, including
// denials, conflicts, redirects and uncertain outcomes. Nil error means HTTP
// completed, not that withdrawal committed. Interpret the native result and
// close its body promptly. Never log or serialize the response: its Request
// retains cookie, synchronizer and token selection. A failure does not prove
// rollback or authorize changing intent; explicit matching repeats belong to
// the caller and native recovery owner, never this helper.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections, not caller client/jar or server
// state. Errors contain fixed text or original context errors, never transport
// details, URLs, credentials, IDs or response bodies.
func IdentitytestSCIMManagedTokenRevokeCookie(owner testing.TB, ctx context.Context, req SCIMManagedTokenRevokeCookieRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "scim_managed_token_revoke_cookie"}
	// go-scim's ParseConnectionID and ParseTokenID delegate to the same public
	// identity parser; do not substitute resource-path or bearer grammars.
	if _, err := identity.ParseSubjectID(req.ConnectionID); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseSubjectID(req.TokenID); err != nil {
		return nil, invalid
	}
	// http/scim/managed_token_revoke_cookie.go requires an incrementable version.
	if req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	route, transport, err := newUsernameRenameRoute(req.Client, req.Origin, req.ReferenceOrigin)
	if err != nil {
		return nil, invalid
	}
	// Preserve the existing browser mutation's HTTP/1 custody without allowing
	// Clone to initialize caller-owned HTTP/2 state during an explicit repeat.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(req.Session, &route.endpoint)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		ConnectionID    string `json:"connectionID"`
		ExpectedVersion uint64 `json:"expectedVersion"`
		TokenID         string `json:"tokenID"`
	}{req.ConnectionID, req.ExpectedVersion, req.TokenID})
	if err != nil {
		return nil, invalid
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
		}
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+"/v1/scim/connection-token-revoke", bytes.NewReader(body))
	if err != nil || route.apply(request) != nil {
		return nil, invalid
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", req.CSRF)
	request.AddCookie(&cookie)
	request.GetBody = nil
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
