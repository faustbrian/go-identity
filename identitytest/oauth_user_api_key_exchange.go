package identitytest

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// OAuthUserAPIKeyExchangeRequest borrows an original modern idk_ USER key and
// configured client_secret_basic credential. It establishes no key ownership
// or authority: native Reference owns current USER, key, client and scope checks.
// Client and Origin use PasswordLoginRequest's verified loopback TLS profile.
// ReferenceOrigin is the exact configured loopback HTTPS issuer, possibly on
// another port; it changes only Host and Origin, never the physical TLS target.
// Transport must select HTTP/1 only, without ForceAttemptHTTP2; this preserves
// borrowed transport configuration across explicit original-key repeats.
// The client configuration must not be mutated concurrently with this call.
//
// APIKey is the original canonical idk_ plus 43-byte base64url secret. ClientID
// is 1..128 ASCII letters, digits, dot, underscore or hyphen; ClientSecret is
// the original canonical 43-byte base64url opaque credential. Scope is an exact
// 1..1024-byte list of 1..16 unique RFC6749 tokens, each at most 128 bytes.
// Resource is the exact configured HTTPS origin, at most 2048 bytes. RequestKey
// is the original 1..256-byte native HTTP token key. Keep identical inputs and
// key for an explicit uncertain-result repeat; never generate a replacement.
type OAuthUserAPIKeyExchangeRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	ClientID        string
	ClientSecret    string
	APIKey          string
	Scope           string
	Resource        string
	RequestKey      string
}

// Format withholds borrowed key, Basic credential, request key and intent.
func (OAuthUserAPIKeyExchangeRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthUserAPIKeyExchangeRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (OAuthUserAPIKeyExchangeRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_user_api_key_exchange_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (OAuthUserAPIKeyExchangeRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_user_api_key_exchange_serialization"}
}

// IdentitytestOAuthUserAPIKeyExchange sends one POST /oauth2/token using the
// standard token-exchange grant, native modern API-key subject type, standard
// access requested type and exact resource, scope and required Idempotency-Key.
// Only configured Basic authentication is used. It is unavailable outside
// tests and never issues a key, uses cookies/CSRF, follows redirects, widens
// scopes or automatically retries, even when the outcome is uncertain.
//
// The native response is returned unread and untouched, including denials.
// Nil error means HTTP completed, not that exchange committed. Reference's
// committed original replay returns invalid_grant without another token; only
// an explicit caller repeat sends the original operation again. Never log or
// serialize the response: Request retains credentials and the body may contain
// the only access token. The caller owns prompt body closure. Test cleanup
// closes it, cancels remaining IO and closes only cloned idle connections.
// Earlier context/client deadlines win over the eight-second bound, including
// response reads. Errors contain fixed text or original context errors, never
// transport diagnostics, credentials, URLs or response contents.
func IdentitytestOAuthUserAPIKeyExchange(owner testing.TB, ctx context.Context, req OAuthUserAPIKeyExchangeRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "oauth_user_api_key_exchange"}
	if !validOAuthUserAPIKeyExchangeFields(req) {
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
	// Reject before cloning so the borrowed client remains unchanged and reusable.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":        {req.APIKey},
		"subject_token_type":   {"urn:golib:params:oauth:token-type:api-key"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"scope":                {req.Scope},
		"resource":             {req.Resource},
	}
	// Native ParseTokenFormWithClientAuthentication also limits encoded forms
	// to 16 KiB, independently of decoded-field limits.
	body := form.Encode()
	if len(body) > 16384 {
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
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/oauth2/token", strings.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Host = issuer.Host
	request.Header.Set("Origin", req.ReferenceOrigin)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Idempotency-Key", req.RequestKey)
	request.SetBasicAuth(url.QueryEscape(req.ClientID), url.QueryEscape(req.ClientSecret))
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

func validOAuthUserAPIKeyExchangeFields(req OAuthUserAPIKeyExchangeRequest) bool {
	// Shape checks follow native client_auth.go, protocol.go and the modern
	// go-identity/apikey Secret profile; none establishes current authority.
	if len(req.ClientID) == 0 || len(req.ClientID) > 128 {
		return false
	}
	for i := range len(req.ClientID) {
		b := req.ClientID[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.') {
			return false
		}
	}
	if len(req.APIKey) != 47 || !strings.HasPrefix(req.APIKey, "idk_") {
		return false
	}
	for _, value := range []string{req.ClientSecret, req.APIKey[4:]} {
		if len(value) != 43 {
			return false
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
		valid := err == nil && len(decoded) == 32
		clear(decoded)
		if !valid {
			return false
		}
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return false
	}
	if len(req.Scope) == 0 || len(req.Scope) > 1024 {
		return false
	}
	scopes := strings.Split(req.Scope, " ")
	if len(scopes) > 16 {
		return false
	}
	seen := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		if len(scope) == 0 || len(scope) > 128 || seen[scope] {
			return false
		}
		for i := range len(scope) {
			b := scope[i]
			if b < 0x21 || b > 0x7e || b == '"' || b == '\\' {
				return false
			}
		}
		seen[scope] = true
	}
	if len(req.Resource) == 0 || len(req.Resource) > 2048 || strings.ContainsAny(req.Resource, "\\*#") {
		return false
	}
	for i := range len(req.Resource) {
		if req.Resource[i] < 0x20 || req.Resource[i] > 0x7e {
			return false
		}
	}
	resource, err := url.Parse(req.Resource)
	return err == nil && resource.Scheme == "https" && resource.Hostname() != "" && resource.User == nil &&
		resource.Path == "" && resource.RawPath == "" && resource.RawQuery == "" && !resource.ForceQuery && resource.Fragment == "" && resource.Opaque == "" && resource.String() == req.Resource
}
