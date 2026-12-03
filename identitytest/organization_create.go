package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OrganizationCreateRequest selects Reference's public bearer-only organization
// creation. Client and Origin use PasswordLoginRequest's verified canonical
// loopback TLS profile, but no cookie jar is required or ever accessed. The
// helper clones client/transport configuration and ignores caller redirects.
// Do not mutate that configuration while the helper or response is in use.
//
// Bearer is an original, already-issued disposable test session token, without
// the Bearer prefix. No login, token issuance or alternate authority is created.
// Name is 1..256 UTF-8 bytes with no surrounding whitespace, ASCII controls or
// DEL. Slug is 1..63 lowercase ASCII letters, digits or hyphens, with no leading
// or trailing hyphen. Inputs are never normalized. RequestKey is an original
// native idempotency key; preserve it and the same inputs after uncertain IO.
// Server authentication, current membership and policy remain authoritative.
type OrganizationCreateRequest struct {
	Client     *http.Client
	Origin     string
	Bearer     string
	Name       string
	Slug       string
	RequestKey string
}

// Format prevents diagnostics from traversing bearer and fixture custody.
func (OrganizationCreateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationCreateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (OrganizationCreateRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: organization create serialization denied")
}

// MarshalText denies implicit textual export of borrowed credentials.
func (OrganizationCreateRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: organization create serialization denied")
}

// IdentitytestOrganizationCreate sends exactly one keyed POST to the public
// /v1/organization/create route, with only the original bearer authority and
// native name/slug body. It is unavailable outside tests. It never uses cookies,
// CSRF, native storage/issuance, redirects, alternate routes or automatic replay
// of a sent body. Parallel calls own independent IO and transport cleanup;
// shared application records and request-key coordination remain caller-owned.
//
// The final response is returned untouched, including denials and redirects.
// A nil error means only that HTTP completed, not that creation committed.
// The response Request retains bearer and key custody: never log or serialize
// it. The caller owns prompt body closure and any created server resources.
// Test cleanup also closes the body, cancels remaining IO and closes only the
// cloned transport's idle connections; it never changes caller cookie custody.
// Earlier context/client deadlines win over the toolkit's eight-second bound,
// which also covers final response reads. Errors contain only fixed text or
// original context errors, never transport details, URLs, credentials or body.
func IdentitytestOrganizationCreate(owner testing.TB, ctx context.Context, req OrganizationCreateRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_create"}
	if req.Client == nil || !validOrganizationCreateFields(req.Name, req.Slug) {
		return nil, invalid
	}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}

	// This is the bearer-only profile; validate TLS without using the
	// browser custody requirement of the cookie-authenticated helpers.
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}{req.Name, req.Slug})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/organization/create", body)
}

// Consumes validated loopback configuration and operation-owned inputs only.
func sendKeyedBearerPOST(owner testing.TB, ctx context.Context, source *http.Client, origin *url.URL, transport *http.Transport, bearer, key, path string, body []byte) (*http.Response, error) {
	ctx, cancel, client := newLoginClient(owner, ctx, source, transport)
	client.Jar = nil
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, identity.InvalidInputError{Field: "bearer_request"}
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set("Idempotency-Key", key)
	// net/http treats Idempotency-Key as replay permission when GetBody exists.
	// Keep server idempotency without replaying an uncertain sent body.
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

func validOrganizationCreateFields(name, slug string) bool {
	// Match go-organization's boundedText/validSlug input contract without
	// introducing a production organization dependency into this test toolkit.
	if len(name) < 1 || len(name) > 256 || !utf8.ValidString(name) || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if r < ' ' || r == 127 {
			return false
		}
	}
	if len(slug) < 1 || len(slug) > 63 || slug[0] == '-' || slug[len(slug)-1] == '-' {
		return false
	}
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
