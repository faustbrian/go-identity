package identitytest

import (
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

// APIKeyRotateRequest selects one original-key, exact-version rotation of a
// personal API key. Client, Origin, Bearer and KeyID follow APIKeyGetRequest's
// verified loopback TLS and original owner custody. Do not mutate the client
// configuration while the helper or response is in use. ExpectedVersion is the
// positive original native version with room for a successor. RequestKey is the
// original native idempotency key; preserve it and every input after uncertain
// IO rather than generating replacement intent. No organization, owner, actor,
// configuration, grant, expiry or alternate authority is selected. Current
// fresh-session, self-owner and policy admission remain server decisions.
type APIKeyRotateRequest struct {
	Client          *http.Client
	Origin          string
	Bearer          string
	KeyID           string
	ExpectedVersion uint64
	RequestKey      string
}

// Format omits the original bearer, request key and fixture data.
func (APIKeyRotateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.APIKeyRotateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (APIKeyRotateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_rotate_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (APIKeyRotateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_rotate_serialization"}
}

// IdentitytestAPIKeyRotate sends one original-key POST to /v1/apikey/rotate
// with only keyID and expectedVersion in its native body and the original owner
// bearer as authority. It is unavailable outside tests and never uses cookies,
// CSRF, redirects, alternate routes or automatic retries. The sent body is
// non-replayable despite the required Idempotency-Key header. A nil error means
// HTTP completed, not that rotation committed or a successor secret arrived.
//
// The original response is returned unread and untouched, including denials
// and redirects. Its reveal-once material is exclusively caller-owned: this
// helper never parses, generates, recovers or logs an API-key secret. The caller
// must promptly close the body and interpret native outcomes. Never log or
// serialize the response: its Request retains the bearer and request key.
// Unknown or lost responses do not authorize replacement issuance; retain the
// original input/key for caller-initiated retry or native status recovery.
// Parallel calls own independent IO and cloned-transport cleanup; server
// records and original-key coordination remain caller-owned. Test cleanup
// closes the body, cancels remaining IO and closes only owned idle connections.
// Earlier context/client deadlines win over the eight-second bound, which also
// covers response reads. Errors contain only fixed text or original context
// errors, never transport details, URLs, credentials or body contents.
func IdentitytestAPIKeyRotate(owner testing.TB, ctx context.Context, req APIKeyRotateRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "apikey_rotate"}
	// Match apikey.Rotation.Validate and ParseKeyID without introducing a
	// production API-key dependency into the test toolkit.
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
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/apikey/rotate", body)
}
