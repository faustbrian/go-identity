package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// APIKeyCreateRequest selects Reference's personal, bearer-only API-key create
// route. Client and Origin use PasswordLoginRequest's verified canonical
// loopback TLS profile, without requiring or accessing a cookie jar. Client
// configuration is cloned; do not mutate it while the helper or response is
// in use. Bearer is an original disposable native session token, without the
// Bearer prefix. No login, token issuance or alternate authority is created.
//
// Name is 1..128 UTF-8 bytes and is never trimmed. Permissions is an explicit
// nonnil sorted, duplicate-free ceiling of at most 64 permissions, each 1..128
// UTF-8 bytes without ASCII whitespace, controls or DEL. An empty slice means
// an empty ceiling; it is not null or an omitted field. ExpiresAt is an original
// absolute nonzero expiry with year 1..9999 and microsecond precision, using a
// whole-minute zone offset representable in JSON. Inputs are never normalized.
// RequestKey is the original native idempotency key; preserve it and the same
// inputs after uncertain IO. Current owner, policy and expiry admission remain
// authoritative server decisions. Organization ownership is not selected.
type APIKeyCreateRequest struct {
	Client      *http.Client
	Origin      string
	Bearer      string
	Name        string
	Permissions []string
	ExpiresAt   time.Time
	RequestKey  string
}

// Format prevents diagnostics from traversing bearer and fixture custody.
func (APIKeyCreateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.APIKeyCreateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (APIKeyCreateRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: API-key create serialization denied")
}

// MarshalText denies implicit textual export of borrowed credentials.
func (APIKeyCreateRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: API-key create serialization denied")
}

// IdentitytestAPIKeyCreate sends one keyed POST to /v1/apikey/create with only
// the original bearer authority and native personal name/permissions/expiresAt
// body. It is unavailable outside tests. It never uses cookies, CSRF, native
// storage/issuance, redirects, alternate routes or automatic replay of a sent
// body. Parallel calls own independent IO and transport cleanup; application
// records and original-key coordination remain caller-owned.
//
// The final response is returned entirely unread and untouched, including a
// reveal-once secret, denials and redirects. A nil error means only that HTTP
// completed, not that creation committed. The caller owns prompt body closure
// and any created server resources. Never log or serialize the response: its
// Request retains the bearer and key, and its body may contain the only secret.
// Test cleanup also closes the body, cancels remaining IO and closes only the
// cloned transport's idle connections, without touching caller cookie custody.
// Earlier context/client deadlines win over the toolkit's eight-second bound,
// which also covers response reads. Errors contain only fixed text or original
// context errors, never transport details, URLs, credentials or body contents.
func IdentitytestAPIKeyCreate(owner testing.TB, ctx context.Context, req APIKeyCreateRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "apikey_create"}
	if !validAPIKeyCreateFields(req) {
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
		Name        string    `json:"name"`
		Permissions []string  `json:"permissions"`
		ExpiresAt   time.Time `json:"expiresAt"`
	}{req.Name, req.Permissions, req.ExpiresAt})
	if err != nil {
		return nil, invalid
	}
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/apikey/create", body)
}

func validAPIKeyCreateFields(req APIKeyCreateRequest) bool {
	// Match apikey.CreateRequest.Validate and validPermissions, plus the HTTP
	// handler's nonnull permissions requirement, without an API-key dependency.
	if len(req.Name) == 0 || len(req.Name) > 128 || !utf8.ValidString(req.Name) || req.Permissions == nil || len(req.Permissions) > 64 {
		return false
	}
	for i, permission := range req.Permissions {
		if len(permission) == 0 || len(permission) > 128 || !utf8.ValidString(permission) || i > 0 && req.Permissions[i-1] >= permission {
			return false
		}
		for _, r := range permission {
			if r <= ' ' || r == 127 {
				return false
			}
		}
	}
	if req.ExpiresAt.IsZero() || req.ExpiresAt.UTC().Year() < 1 || req.ExpiresAt.UTC().Year() > 9999 || req.ExpiresAt.Nanosecond()%1000 != 0 {
		return false
	}
	// time.Time's RFC3339 JSON form discards offset seconds. Reject such a zone
	// rather than silently changing the caller's original absolute expiry.
	_, offset := req.ExpiresAt.Zone()
	return offset%60 == 0
}
