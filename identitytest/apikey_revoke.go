package identitytest

import (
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

// APIKeyGetRequest selects one existing personal API key's stored metadata.
// Client and Origin use APIKeyCreateRequest's verified canonical loopback TLS
// profile; client configuration is cloned and cookie custody is never accessed.
// Do not mutate that configuration while the helper or response is in use.
// Bearer is the original disposable owner's native session token, without the
// Bearer prefix. KeyID is an original 1..128-byte UTF-8 native ID without ASCII
// whitespace, controls or DEL; punctuation is preserved, not interpreted.
// No organization, actor, configuration, request key or alternate authority is
// selected. Current server authentication and policy authorize every read.
type APIKeyGetRequest struct {
	Client *http.Client
	Origin string
	Bearer string
	KeyID  string
}

// Format omits the original bearer and fixture data.
func (APIKeyGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.APIKeyGetRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (APIKeyGetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_get_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (APIKeyGetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_get_serialization"}
}

// IdentitytestAPIKeyGet sends one bodyless GET to /v1/apikey/get with only an
// escaped keyID query and the original owner bearer. It is unavailable outside
// tests. It never issues credentials, uses cookies, CSRF, redirects, alternate
// routes or automatic retries. Stored metadata can include revoked or expired
// keys; a successful read does not establish credential usability or fresh
// sensitive-change authority, and a nil error means only HTTP completed.
//
// The original response is returned unread and untouched, including denials
// and redirects. The caller must promptly close its body and interpret native
// results. Never log or serialize the response: its Request retains the bearer.
// Parallel calls own independent IO and cloned-transport cleanup. Test cleanup
// closes the body, cancels remaining IO and closes only owned idle connections.
// Earlier context/client deadlines win over the eight-second bound, which also
// covers response reads. Errors contain only fixed text or original context
// errors, never transport details, URLs, credentials or body contents.
func IdentitytestAPIKeyGet(owner testing.TB, ctx context.Context, req APIKeyGetRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "apikey_get"}
	// ParseKeyID uses the same opaque bounded shape as the organization IDs;
	// reuse that predicate without adding a production API-key dependency.
	if !validOrganizationUpdateID(req.KeyID) {
		return nil, invalid
	}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	address := origin.String() + "/v1/apikey/get?" + url.Values{"keyID": {req.KeyID}}.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Authorization", "Bearer "+req.Bearer)
	response, err := client.Do(request)
	if err != nil {
		err = passwordLoginError(ctx)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

// APIKeyRevokeRequest selects one original-key, exact-version revocation of a
// personal API key. Client, Origin, Bearer and KeyID follow APIKeyGetRequest.
// ExpectedVersion is the positive original native version and must leave room
// for a successor. Obtain it from public create/read results. RequestKey is the
// original native idempotency key. Preserve the same fields for any caller-
// initiated retry after uncertain IO; the helper never generates or renews
// authority, a key or a command. Current fresh-session and policy requirements
// remain authoritative server decisions.
type APIKeyRevokeRequest struct {
	Client          *http.Client
	Origin          string
	Bearer          string
	KeyID           string
	ExpectedVersion uint64
	RequestKey      string
}

// Format omits the original bearer, request key and fixture data.
func (APIKeyRevokeRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.APIKeyRevokeRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (APIKeyRevokeRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_revoke_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (APIKeyRevokeRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_revoke_serialization"}
}

// IdentitytestAPIKeyRevoke sends one original-key POST to the canonical native
// /v1/apikey/delete route, not a synthesized revoke path. Its only body fields
// are keyID and expectedVersion; its only authority is the original bearer.
// It is unavailable outside tests. It shares APIKeyGet's unread raw response,
// bounded IO, cleanup and no-cookie/no-redirect/no-retry behavior, and prevents
// net/http replay of a sent body despite the required Idempotency-Key header.
// A nil error reports HTTP completion, not committed revocation. Never infer
// success from missing metadata or log the returned credential-bearing Request.
// Revocation is terminal; server records and original-key coordination remain
// caller-owned, and no secret is issued or recovered by this helper.
func IdentitytestAPIKeyRevoke(owner testing.TB, ctx context.Context, req APIKeyRevokeRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "apikey_revoke"}
	// Match apikey.Revocation.Validate's native ID and incrementable version.
	if !validOrganizationUpdateID(req.KeyID) || req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) {
		return nil, invalid
	}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		KeyID           string `json:"keyID"`
		ExpectedVersion uint64 `json:"expectedVersion"`
	}{KeyID: req.KeyID, ExpectedVersion: req.ExpectedVersion})
	if err != nil {
		return nil, invalid
	}
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/apikey/delete", body)
}
