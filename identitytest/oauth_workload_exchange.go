package identitytest

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// OAuthWorkloadExchangeRequest selects Reference's standard RFC8693 workload
// exchange using one configured client_secret_basic credential. Client and
// Origin use PasswordLoginRequest's verified canonical loopback TLS profile;
// no cookie jar is required or accessed. Only HTTP/1 is selected; HTTP/2 opt-ins
// are rejected before cloning. Client configuration is cloned and must not be
// mutated concurrently while the helper or response is in use.
//
// ClientID is the original configured 1..128-byte ASCII identifier using only
// letters, digits, dot, underscore or hyphen. ClientSecret and SubjectToken are
// original canonical 43-byte base64url encodings of 32-byte opaque credentials;
// this helper neither creates credentials nor establishes their authority.
// Scope explicitly requests narrowing: 1..1024 bytes containing 1..16 unique
// RFC6749 scope tokens, each 1..128 bytes, separated by one space. Resource is
// one exact HTTPS origin of at most 2048 bytes. Inputs are never normalized.
// Native current client/source authority, scope and lineage remain server-owned.
type OAuthWorkloadExchangeRequest struct {
	Client       *http.Client
	Origin       string
	ClientID     string
	ClientSecret string
	SubjectToken string
	Scope        string
	Resource     string
}

// Format prevents diagnostics from traversing borrowed credential custody.
func (OAuthWorkloadExchangeRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthWorkloadExchangeRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (OAuthWorkloadExchangeRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: workload exchange serialization denied")
}

// MarshalText denies implicit textual export of borrowed credentials.
func (OAuthWorkloadExchangeRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: workload exchange serialization denied")
}

// IdentitytestOAuthWorkloadExchange sends exactly one form POST to /oauth2/token
// with RFC6749 form-escaped Basic components, the standard token-exchange grant,
// standard access subject/requested types, and the original source, scope and
// resource. It is unavailable outside tests. It never uses cookies, CSRF,
// idempotency headers, private grants, issuance, redirects or automatic replay.
// Parallel calls own independent IO and cloned-transport cleanup.
//
// The final response is returned entirely unread and untouched, including
// denials and redirects. A nil error means only that HTTP completed, not that
// exchange committed. Never log or serialize the response: its Request retains
// Basic/source custody and its body may reveal the only descendant token.
// The caller owns prompt body closure and any server resources. Test cleanup
// also closes the body, cancels remaining IO and closes only cloned idle
// connections, never the caller's jar or original transport. Earlier context
// and client deadlines win over the eight-second bound, including body reads.
// Errors contain only fixed text or original context errors, never transport
// diagnostics, credentials, URLs or response contents.
func IdentitytestOAuthWorkloadExchange(owner testing.TB, ctx context.Context, req OAuthWorkloadExchangeRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "oauth_workload_exchange"}
	if !validOAuthWorkloadExchangeFields(req) {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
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
		"subject_token":        {req.SubjectToken},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:access_token"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"scope":                {req.Scope},
		"resource":             {req.Resource},
	}
	body := form.Encode()
	// go-oauth-server ParseTokenFormWithClientAuthentication bounds the encoded
	// form to 16 KiB before parsing, independently of decoded field bounds.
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
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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

func validOAuthWorkloadExchangeFields(req OAuthWorkloadExchangeRequest) bool {
	// Match go-oauth-server client_auth.go's identifier/opaque32 and
	// protocol.go's parseScopes/validOrigin, without importing a server module.
	if len(req.ClientID) == 0 || len(req.ClientID) > 128 {
		return false
	}
	for i := range len(req.ClientID) {
		b := req.ClientID[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.') {
			return false
		}
	}
	for _, value := range []string{req.ClientSecret, req.SubjectToken} {
		if len(value) != 43 {
			return false
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil || len(decoded) != 32 {
			return false
		}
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
	if err != nil || resource.Scheme != "https" || resource.Hostname() == "" || resource.User != nil {
		return false
	}
	if resource.Path != "" || resource.RawPath != "" || resource.RawQuery != "" || resource.ForceQuery || resource.Fragment != "" || resource.Opaque != "" {
		return false
	}
	return resource.String() == req.Resource
}
