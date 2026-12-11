package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// APIKeyUpdateRequest selects one original-key, exact-version replacement of a
// personal API key's name and permission ceiling. Client, Origin, Bearer and
// KeyID follow APIKeyGetRequest's verified loopback TLS and original owner
// custody. Do not mutate client configuration or Permissions while calling.
// ExpectedVersion is the positive original native version with room for a
// successor. RequestKey is the original native idempotency key; preserve it and
// all inputs after uncertain IO rather than generating replacement intent.
//
// Name is 1..128 UTF-8 bytes and is never trimmed. Permissions is an explicit
// nonnil, bytewise sorted, duplicate-free list of at most 64 permissions, each
// 1..128 UTF-8 bytes without ASCII whitespace, controls or DEL. An empty slice
// removes every permission; nil is invalid, not inheritance. To rename only,
// supply the unchanged permission ceiling. No organization, owner, profile,
// credential, expiry, lineage or alternate authority is selected. Current
// fresh-session, owner, narrowing and policy admission remain server decisions.
type APIKeyUpdateRequest struct {
	Client          *http.Client
	Origin          string
	Bearer          string
	KeyID           string
	ExpectedVersion uint64
	Name            string
	Permissions     []string
	RequestKey      string
}

// Format omits the original bearer, request key and fixture data.
func (APIKeyUpdateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.APIKeyUpdateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (APIKeyUpdateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_update_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (APIKeyUpdateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_update_serialization"}
}

// IdentitytestAPIKeyUpdate sends one original-key POST to /v1/apikey/update
// with only keyID, expectedVersion, name and permissions in its native body and
// the original owner bearer as authority. It is unavailable outside tests and
// never uses cookies, CSRF, redirects, alternate routes or automatic retries.
// The sent body is non-replayable despite the required Idempotency-Key header.
// No secret is issued or recovered, and a nil error means HTTP completed, not
// that the metadata update committed or changed current credential authority.
//
// The original response is returned unread and untouched, including denials
// and redirects. The caller must promptly close its body and interpret native
// results. Never log or serialize the response: its Request retains the bearer
// and request key. Parallel calls own independent IO and cloned-transport
// cleanup; server records and original-key coordination remain caller-owned.
// Test cleanup closes the body, cancels remaining IO and closes only owned idle
// connections. Earlier context/client deadlines win over the eight-second
// bound, which also covers response reads. Errors contain only fixed text or
// original context errors, never transport details, URLs, credentials or bodies.
func IdentitytestAPIKeyUpdate(owner testing.TB, ctx context.Context, req APIKeyUpdateRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "apikey_update"}
	if !validAPIKeyUpdateFields(req) {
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
		KeyID           string   `json:"keyID"`
		ExpectedVersion uint64   `json:"expectedVersion"`
		Name            string   `json:"name"`
		Permissions     []string `json:"permissions"`
	}{req.KeyID, req.ExpectedVersion, req.Name, req.Permissions})
	if err != nil {
		return nil, invalid
	}
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/apikey/update", body)
}

func validAPIKeyUpdateFields(req APIKeyUpdateRequest) bool {
	// Match apikey.UpdateRequest.Validate and validPermissions without adding
	// a production API-key dependency. Their opaque IDs and permission entries
	// use the same bounded shape as validOrganizationUpdateID.
	if !validOrganizationUpdateID(req.KeyID) || req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) {
		return false
	}
	if len(req.Name) == 0 || len(req.Name) > 128 || !utf8.ValidString(req.Name) || req.Permissions == nil || len(req.Permissions) > 64 {
		return false
	}
	for i, permission := range req.Permissions {
		if !validOrganizationUpdateID(permission) || i > 0 && req.Permissions[i-1] >= permission {
			return false
		}
	}
	return true
}
