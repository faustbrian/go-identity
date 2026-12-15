package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// APIKeyVerifyRequest selects public modern API-key verification, not session
// authentication or key management. Client and Origin use the existing
// verified canonical loopback TLS profile, with cloned transport ownership and
// no cookie-jar access. Do not mutate their configuration while the helper or
// response is in use. Bearer is the original canonical idk_ API key, without
// the Bearer prefix; an ordinary session token or legacy key is not accepted.
// RequiredPermissions is an explicit nonnil list of at most 64 native 1..128
// UTF-8 byte permission strings without ASCII whitespace, controls or DEL.
// Empty requests no permissions. Order, duplicates, case and bytes are sent
// unchanged for the server's canonicalization and current authority checks.
// No tenant, configuration, owner, attempt, debit or idempotency key is selected.
type APIKeyVerifyRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	RequiredPermissions []string
}

// Format withholds the borrowed credential and permission intent.
func (APIKeyVerifyRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.APIKeyVerifyRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (APIKeyVerifyRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_verify_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (APIKeyVerifyRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "apikey_verify_serialization"}
}

// IdentitytestAPIKeyVerify sends exactly one POST /v1/apikey/verify with one
// Authorization Bearer and only requiredPermissions in its JSON body. It is
// unavailable outside tests. It never uses cookies, CSRF, Idempotency-Key,
// redirects, alternate authority or automatic retries. Native verification
// owns its original attempt; uncertain IO never causes a replacement attempt.
//
// The original response is returned unread and untouched, including denials,
// redirects and unknown outcomes. A nil error means HTTP completed, not that
// the key is valid or current. The helper never parses a principal, credential
// or recovery response. The caller owns prompt body closure and interpretation;
// never log or serialize the response because Request retains the raw key.
// Test cleanup closes the body, cancels remaining IO and closes only cloned
// idle connections. Earlier context/client deadlines win over the shared
// eight-second bound, including response reads. Errors preserve original
// context errors or fixed text, never transport diagnostics or credentials.
func IdentitytestAPIKeyVerify(owner testing.TB, ctx context.Context, req APIKeyVerifyRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "apikey_verify"}
	if len(req.Bearer) != 47 || !strings.HasPrefix(req.Bearer, "idk_") || req.RequiredPermissions == nil || len(req.RequiredPermissions) > 64 {
		return nil, invalid
	}
	// The native modern key suffix has exactly the canonical 32-byte opaque
	// shape already owned by session.ParseToken; parsing grants no authority.
	if _, err := session.ParseToken(req.Bearer[4:]); err != nil {
		return nil, invalid
	}
	for _, permission := range req.RequiredPermissions {
		if !validOrganizationUpdateID(permission) {
			return nil, invalid
		}
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		RequiredPermissions []string `json:"requiredPermissions"`
	}{RequiredPermissions: req.RequiredPermissions})
	if err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/apikey/verify", bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+req.Bearer)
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
