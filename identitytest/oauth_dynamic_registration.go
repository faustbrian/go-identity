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
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// OAuthDynamicRegistrationRequest borrows an original caller-owned initial
// access token and exact seven native registration metadata fields. Public and
// AuthenticationMethod are independent selections, not inferred defaults;
// native Reference owns their compatibility, token admission and registration.
// No helper issues an initial token or claims that a supplied token is valid.
//
// Client and Origin use PasswordLoginRequest's verified loopback TLS profile,
// without a cookie jar requirement. ReferenceOrigin is the exact configured
// loopback HTTPS issuer; it selects Host and Origin, not the physical TLS
// destination. Transport must select HTTP/1 only without ForceAttemptHTTP2.
// Inputs and borrowed client configuration must not change during the call.
// Metadata is bounded to the selected Reference's 16 KiB encoded JSON limit;
// initial-token syntax follows http/credentials.go's 1..8192-byte Bearer grammar.
type OAuthDynamicRegistrationRequest struct {
	Client               *http.Client
	Origin               string
	ReferenceOrigin      string
	InitialAccessToken   string
	Public               bool
	RedirectURIs         []string
	GrantTypes           []string
	ResponseTypes        []string
	AuthenticationMethod string
	Scope                string
	ClientName           string
}

// Format withholds initial authorization, registration intent and transport.
func (OAuthDynamicRegistrationRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthDynamicRegistrationRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed initial authorization.
func (OAuthDynamicRegistrationRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_dynamic_registration_serialization"}
}

// MarshalText refuses implicit textual export of borrowed authorization.
func (OAuthDynamicRegistrationRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_dynamic_registration_serialization"}
}

// IdentitytestOAuthDynamicRegistration sends one POST /oauth2/register with
// the original Bearer token and exact seven JSON metadata fields. It is only
// available in tests. It does not enroll a client administratively, mint
// authority, use cookies/CSRF, follow redirects, select RFC7592 management,
// supply an idempotency key or retry an uncertain registration. Only an explicit
// caller decision can repeat an attempt; native single-use token admission
// remains authoritative even if the previous response was lost.
//
// The native response is returned unread and untranslated, including denials.
// Nil error means HTTP completed, not registration committed. Public responses
// contain no secret; a fresh committed confidential response may contain its
// only original secret. Never log or serialize the response: its Request
// retains the initial token and its body may contain that confidential secret.
// The caller owns prompt body closure. Test cleanup also closes the response,
// cancels remaining IO and closes only cloned idle connections. Earlier
// context/client deadlines win over the shared eight-second bound, including
// response reads. Errors omit authorization, metadata, URLs, response content
// and transport diagnostics. The helper is safe for concurrent calls with
// immutable inputs and separate lifecycle owners.
func IdentitytestOAuthDynamicRegistration(owner testing.TB, ctx context.Context, req OAuthDynamicRegistrationRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "oauth_dynamic_registration"}
	if !validOAuthRegistrationBearer(req.InitialAccessToken) || !boundedOAuthRegistrationMetadata(req) {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	issuer, _, err := validateVerifiedLoopbackClient(req.Client, req.ReferenceOrigin)
	if err != nil {
		return nil, invalid
	}
	// Go 1.27 Transport.Clone initializes an opted-in HTTP/2 source transport.
	// Reject before cloning to preserve the borrowed reusable configuration.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	// Project only http/oauthserver/dynamic_registration.go's exact seven
	// fields, preserving order, duplicates and empty selections for native
	// validation instead of silently normalizing registration intent.
	body, err := json.Marshal(struct {
		Public    bool     `json:"public"`
		Redirects []string `json:"redirect_uris"`
		Grants    []string `json:"grant_types"`
		Responses []string `json:"response_types"`
		Method    string   `json:"token_endpoint_auth_method"`
		Scope     string   `json:"scope"`
		Name      string   `json:"client_name"`
	}{req.Public, req.RedirectURIs, req.GrantTypes, req.ResponseTypes, req.AuthenticationMethod, req.Scope, req.ClientName})
	if err != nil || len(body) > maximumPasswordLoginBytes {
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
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/oauth2/register", bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Host = issuer.Host
	request.Header.Set("Origin", req.ReferenceOrigin)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+req.InitialAccessToken)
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

func validOAuthRegistrationBearer(token string) bool {
	// This is only http/credentials.go's bounded transport syntax, not native
	// initial-token verification, issuance, ownership or single-use admission.
	if len(token) == 0 || len(token) > 8192 || token[0] == '=' {
		return false
	}
	padding := false
	for i := range len(token) {
		b := token[i]
		if b == '=' {
			padding = true
			continue
		}
		if padding || !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("-._~+/", rune(b))) {
			return false
		}
	}
	return true
}

func boundedOAuthRegistrationMetadata(req OAuthDynamicRegistrationRequest) bool {
	// Bound work before json.Marshal allocation, then check actual escaped
	// encoding against Reference's existing request-body limit at the call site.
	remaining := maximumPasswordLoginBytes
	for _, value := range []string{req.AuthenticationMethod, req.Scope, req.ClientName} {
		if len(value) > remaining || !utf8.ValidString(value) {
			return false
		}
		remaining -= len(value)
	}
	for _, values := range [][]string{req.RedirectURIs, req.GrantTypes, req.ResponseTypes} {
		for _, value := range values {
			// Even an empty array member needs two quotes in its JSON encoding.
			if remaining < 2 || len(value) > remaining-2 || !utf8.ValidString(value) {
				return false
			}
			remaining -= len(value) + 2
		}
	}
	return true
}
