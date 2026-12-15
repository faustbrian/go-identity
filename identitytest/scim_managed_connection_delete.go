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

// SCIMManagedConnectionDeleteRequest selects one original managed SCIM
// connection revision for native browser deletion. Client and Origin use
// PasswordLoginRequest's physical verified-loopback TLS profile, restricted to
// HTTP/1. ReferenceOrigin is explicitly that same Origin or the fixture's exact
// configured HTTPS DNS origin, used only for HTTP Host and Origin. Session is
// the original adopted ordinary administrator cookie for the physical Origin.
// Client.Jar is neither consulted nor updated. CSRF is that session's original
// stored synchronizer, never created or replaced here.
//
// ConnectionID is the exact original canonical nonzero 128-bit native identity;
// ExpectedVersion is the positive incrementable native connection revision.
// Preserve the original session, synchronizer and selection after uncertainty
// or local authority denial. Only an explicit caller repeat requests native
// original-result recovery; no key, discovery or newer selector is substituted.
// Input validation grants no org:scim-write authority. Do not mutate inputs,
// fixture or client configuration during a call or response read.
type SCIMManagedConnectionDeleteRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	Session         SessionFixture
	CSRF            string
	ConnectionID    string
	ExpectedVersion uint64
}

// Format withholds original browser custody and connection selection.
func (SCIMManagedConnectionDeleteRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SCIMManagedConnectionDeleteRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (SCIMManagedConnectionDeleteRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_connection_delete_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (SCIMManagedConnectionDeleteRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_connection_delete_serialization"}
}

// IdentitytestSCIMManagedConnectionDelete sends one POST
// /v1/scim/connection-delete containing only connectionID and expectedVersion,
// with the original adopted cookie, exact Origin and stored CSRF. It is
// unavailable outside tests. It sends no bearer or Idempotency-Key, follows no
// redirect, automatically repeats no request and performs no connection
// discovery, credential replacement, cleanup or fallback. Response cookies and
// synchronizers are never adopted; the sent body is not replayable.
//
// The original verified response is returned unread and untranslated, including
// denials, conflicts, redirects and uncertain outcomes. Nil error means HTTP
// completed, not that deletion was admitted or cleanup finished. Local bearer
// denial, closing or a pending cascade never establishes completed erasure.
// The native owner alone reports cascade identity, generation and cleanup
// status. Interpret its result and promptly close the body. Never log or
// serialize the response: its Request retains cookie, synchronizer and intent.
// A failure does not prove rollback or authorize changing the original intent.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections, not caller client/jar or server
// state. Errors contain fixed text or original context errors, never transport
// details, URLs, credentials, IDs or response bodies.
func IdentitytestSCIMManagedConnectionDelete(owner testing.TB, ctx context.Context, req SCIMManagedConnectionDeleteRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "scim_managed_connection_delete"}
	// go-scim's ParseConnectionID uses the public identity subject parser;
	// ConnectionDeleteRequest.Validate requires an incrementable version.
	if _, err := identity.ParseSubjectID(req.ConnectionID); err != nil {
		return nil, invalid
	}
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
	// Transport.Clone may initialize caller-owned HTTP/2 state. Preserve the
	// original browser for explicit repeats, as in scim_managed_token_revoke_cookie.go.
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
	}{req.ConnectionID, req.ExpectedVersion})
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
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+"/v1/scim/connection-delete", bytes.NewReader(body))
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
