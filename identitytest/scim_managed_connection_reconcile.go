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
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SCIMManagedConnectionReconcileRequest selects one original managed SCIM
// connection dry-run. Client and Origin use PasswordLoginRequest's canonical
// verified-loopback TLS profile, restricted to HTTP/1. Client.Jar must be the
// caller's nonnil isolated browser jar containing its ordinary session. The
// helper borrows that same jar; it neither manufactures cookie authority nor
// adopts a replacement synchronizer. Do not mutate inputs/client configuration
// or concurrently share the jar with another session dialog during the call.
//
// CSRF is the original stored session synchronizer. RequestKey is the exact
// original 1..256-byte HTTP token key. ConnectionID is the canonical nonzero
// 128-bit native connection ID; ExpectedVersion is positive, including the
// maximum uint64 because reconciliation does not require a successor version.
// Limit is 1..500; the native executor may impose smaller effective limits.
// Cursor is empty initially and otherwise the exact native continuation, at
// most 512 UTF-8 bytes. Never interpret, normalize or substitute a reconciliation
// cursor for a next-page cursor. Retain all original inputs after uncertainty;
// only an explicit caller repeat requests the native owner's recovery.
//
// Input validation grants no fresh org:scim-reconcile authority. The native
// server owns authentication, admission, cursor binding and attributed results.
type SCIMManagedConnectionReconcileRequest struct {
	Client          *http.Client
	Origin          string
	CSRF            string
	RequestKey      string
	ConnectionID    string
	ExpectedVersion uint64
	Limit           uint16
	Cursor          string
}

// Format withholds original browser custody, connection selection and cursor.
func (SCIMManagedConnectionReconcileRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SCIMManagedConnectionReconcileRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (SCIMManagedConnectionReconcileRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_connection_reconcile_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (SCIMManagedConnectionReconcileRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_connection_reconcile_serialization"}
}

// IdentitytestSCIMManagedConnectionReconcile sends exactly one POST to
// /v1/scim/connection-reconcile with only connectionID, expectedVersion,
// mode="dry-run", limit and optional cursor. It is unavailable outside tests.
// It uses the original browser jar, exact Origin, original stored CSRF and
// original Idempotency-Key. It sends no bearer or alternate authority, creates
// no proof/key, follows no redirect and never automatically retries. There is
// no repair/apply mode or cursor discovery/advancement. The body is not replayable.
//
// The original response is returned unread and untranslated, including denial,
// conflict, redirects and uncertain outcomes. Nil error means HTTP completed,
// not that native admission or a dry-run succeeded, and never proves repairs.
// Interpret the native result and promptly close its body. Never log or
// serialize the response: its Request retains cookie, synchronizer, key and
// selection. Response cookies pass through the borrowed jar's own policy;
// response synchronizers are not adopted by this helper.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, cancels remaining
// IO and closes only cloned idle connections, not the original client/jar or
// server state. Errors contain fixed text or original context errors, never
// transport details, URLs, credentials, IDs, cursors or response bodies.
func IdentitytestSCIMManagedConnectionReconcile(owner testing.TB, ctx context.Context, req SCIMManagedConnectionReconcileRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "scim_managed_connection_reconcile"}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	if req.Client.Jar == nil || (reflect.ValueOf(req.Client.Jar).Kind() == reflect.Pointer && reflect.ValueOf(req.Client.Jar).IsNil()) {
		return nil, invalid
	}
	// Transport.Clone may initialize caller-owned HTTP/2 state. The original
	// browser mutation/recovery profile must remain HTTP/1, as in username_rename.go.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	body, err := scimManagedConnectionReconcileBody(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	response, err := sendSCIMManagedConnectionReconcile(owner, ctx, client, origin, req, body)
	if err != nil {
		cancel()
		owned.CloseIdleConnections()
		return nil, err
	}
	return response, nil
}

func scimManagedConnectionReconcileBody(req SCIMManagedConnectionReconcileRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "scim_managed_connection_reconcile"}
	// go-scim's ParseConnectionID uses the public identity subject parser.
	if _, err := identity.ParseSubjectID(req.ConnectionID); err != nil {
		return nil, invalid
	}
	// http/scim/managed_connection_reconcile.go bounds pages/cursors, while
	// scim.ConnectionReconcileRequest.Validate permits every positive version.
	// Reject malformed UTF-8 rather than let encoding/json replace cursor bytes.
	if req.ExpectedVersion == 0 || req.Limit == 0 || req.Limit > 500 || len(req.Cursor) > 512 || !utf8.ValidString(req.Cursor) {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		ConnectionID    string `json:"connectionID"`
		ExpectedVersion uint64 `json:"expectedVersion"`
		Mode            string `json:"mode"`
		Limit           uint16 `json:"limit"`
		Cursor          string `json:"cursor,omitempty"`
	}{req.ConnectionID, req.ExpectedVersion, "dry-run", req.Limit, req.Cursor})
	if err != nil || len(body) > 4096 {
		return nil, invalid
	}
	return body, nil
}

func sendSCIMManagedConnectionReconcile(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, input SCIMManagedConnectionReconcileRequest, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/scim/connection-reconcile", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "scim_managed_connection_reconcile"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", input.CSRF)
	request.Header.Set("Idempotency-Key", input.RequestKey)
	// Native original-key recovery does not authorize net/http to replay a
	// sent body after uncertain IO; the caller alone chooses an explicit repeat.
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
	return response, nil
}
