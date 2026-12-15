package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SCIMManagedConnectionRotateRequest selects one original managed SCIM bearer
// rotation. Client and Origin use PasswordLoginRequest's canonical verified-
// loopback TLS profile, restricted to HTTP/1. Client.Jar must be the caller's
// nonnil isolated browser jar containing its ordinary session. The helper
// borrows that same jar; it neither manufactures cookie authority nor adopts a
// replacement synchronizer. Do not mutate inputs/client configuration or share
// the jar concurrently with another session dialog during the call.
//
// CSRF is the original stored session synchronizer. ConnectionID is the
// canonical nonzero 128-bit native connection ID; ExpectedVersion is positive
// and less than MaxUint64, leaving room for the native successor. There is no
// request key. Retain the original inputs after uncertainty; the helper never
// repeats issuance or attempts recovery. Input validation grants no fresh
// org:scim-write authority; native authentication and admission remain required.
type SCIMManagedConnectionRotateRequest struct {
	Client          *http.Client
	Origin          string
	CSRF            string
	ConnectionID    string
	ExpectedVersion uint64
}

// Format withholds original browser custody and connection selection.
func (SCIMManagedConnectionRotateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SCIMManagedConnectionRotateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (SCIMManagedConnectionRotateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_connection_rotate_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (SCIMManagedConnectionRotateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_connection_rotate_serialization"}
}

// IdentitytestSCIMManagedConnectionRotate sends exactly one keyless POST to
// /v1/scim/connection-rotate with only connectionID and expectedVersion. It is
// unavailable outside tests. It uses the original browser jar, exact Origin
// and original stored CSRF. It sends no bearer or alternate authority, creates
// no proof/key, follows no redirect and never automatically retries. The body
// is not replayable. No automatic repeat, token reveal or recovery is attempted.
//
// The original response is returned unread and untranslated, including denial,
// conflict, redirects and uncertain outcomes. It may contain a reveal-once
// successor credential: only the caller may deliberately read and adopt it.
// Nil error means HTTP completed, not that native admission or rotation
// succeeded. Promptly close the body. Never log or serialize the response;
// its body and Request can retain credentials, cookies and intent. Response
// cookies pass through the borrowed jar's own policy, but response synchronizers
// are not adopted by this helper.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, cancels remaining
// IO and closes only cloned idle connections, not the original client/jar or
// server state. Errors contain fixed text or original context errors, never
// transport details, URLs, credentials, IDs or response bodies.
func IdentitytestSCIMManagedConnectionRotate(owner testing.TB, ctx context.Context, req SCIMManagedConnectionRotateRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "scim_managed_connection_rotate"}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	if req.Client.Jar == nil || (reflect.ValueOf(req.Client.Jar).Kind() == reflect.Pointer && reflect.ValueOf(req.Client.Jar).IsNil()) {
		return nil, invalid
	}
	// Transport.Clone may initialize caller-owned HTTP/2 state. The original
	// browser mutation profile stays HTTP/1, as in username_rename.go.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	body, err := scimManagedConnectionRotateBody(req)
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
	response, err := sendSCIMManagedConnectionRotate(owner, ctx, client, origin, req, body)
	if err != nil {
		cancel()
		owned.CloseIdleConnections()
		return nil, err
	}
	return response, nil
}

func scimManagedConnectionRotateBody(req SCIMManagedConnectionRotateRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "scim_managed_connection_rotate"}
	// go-scim's ParseConnectionID uses the public identity subject parser.
	if _, err := identity.ParseSubjectID(req.ConnectionID); err != nil {
		return nil, invalid
	}
	// http/scim/managed_rotation.go requires room for exactly one successor.
	if req.ExpectedVersion == 0 || req.ExpectedVersion == math.MaxUint64 {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		ConnectionID    string `json:"connectionID"`
		ExpectedVersion uint64 `json:"expectedVersion"`
	}{req.ConnectionID, req.ExpectedVersion})
	if err != nil || len(body) > 4096 {
		return nil, invalid
	}
	return body, nil
}

func sendSCIMManagedConnectionRotate(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, input SCIMManagedConnectionRotateRequest, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/scim/connection-rotate", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "scim_managed_connection_rotate"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", input.CSRF)
	// A keyless reveal-once issuance must not be replayed after uncertain IO.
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
