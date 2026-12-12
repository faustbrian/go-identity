package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// SCIMUserGetRequest selects one existing managed SCIM User. Client and Origin
// use PasswordLoginRequest's canonical verified loopback TLS profile, without
// its cookie jar requirement. The client must permit HTTP/1.1 without opting
// into HTTP/2. Do not mutate inputs or client configuration during the call or
// while its response is in use.
//
// Bearer is the original issued managed SCIM bearer without its scheme. Only
// the native HTTP bearer grammar is checked locally; it is opaque, not a
// session token. ResourceID is the original canonical unescaped 1..128-byte
// unreserved path segment, excluding dot, dot-dot and .search. Attributes and
// ExcludedAttributes are original projection scalars, omitted when empty and
// encoded exactly once. Native schema semantics, current managed connection,
// organization and operation authority remain server-owned. The complete
// request URI is bounded by the HTTP owner's absolute 8192-byte ceiling; a
// selected server can impose smaller limits.
type SCIMUserGetRequest struct {
	Client             *http.Client
	Origin             string
	Bearer             string
	ResourceID         string
	Attributes         string
	ExcludedAttributes string
}

// Format withholds the bearer, selectors and client configuration.
func (SCIMUserGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SCIMUserGetRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed bearer and fixture custody.
func (SCIMUserGetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_user_get_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (SCIMUserGetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_user_get_serialization"}
}

// IdentitytestSCIMUserGet sends one bodyless GET /scim/v2/Users/{resource_id}
// with only the original managed SCIM bearer and optional native projections.
// It is unavailable outside tests. It creates no authority, never decodes a
// bearer as a session, uses no cookies or Origin header, follows no redirects,
// retries no request and selects no alternative route, caller scope, conditional
// read, range or idempotency key. The shipped User Get route forbids conditional
// reads; its exact returned ETag is response custody, not a helper selector.
//
// The original verified HTTPS response is returned unread and untranslated,
// including native errors, ETag and redirects. A nil error means HTTP completed,
// not that native authentication or authorization succeeded. The caller must
// interpret the native response and promptly close its body. Never log or
// serialize the response: its Request retains the bearer and fixture selectors.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Calls own independent cloned transports and ignore
// the caller's jar and redirect policy. Test cleanup closes the response body,
// cancels remaining IO and closes only owned idle connections. Errors preserve
// context cancellation but omit URLs, credentials, selectors, bodies and
// transport diagnostics.
func IdentitytestSCIMUserGet(owner testing.TB, ctx context.Context, req SCIMUserGetRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "scim_user_get"}
	if !validSCIMUserGetID(req.ResourceID) || !validSCIMUserGetBearer(req.Bearer) {
		return nil, invalid
	}
	// http/decode.go caps every selected network profile at 8192 URL bytes.
	// Bound before encoding; native projection syntax is deliberately not parsed.
	if len(req.Attributes) > 8192 || len(req.ExcludedAttributes) > 8192 || !utf8.ValidString(req.Attributes) || !utf8.ValidString(req.ExcludedAttributes) {
		return nil, invalid
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	endpoint.Path = "/scim/v2/Users/" + req.ResourceID
	query := url.Values{}
	if req.Attributes != "" {
		query.Set("attributes", req.Attributes)
	}
	if req.ExcludedAttributes != "" {
		query.Set("excludedAttributes", req.ExcludedAttributes)
	}
	endpoint.RawQuery = query.Encode()
	if len(endpoint.RequestURI()) > 8192 {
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
	responseOwned := false
	defer func() {
		if !responseOwned {
			cancel()
			owned.CloseIdleConnections()
		}
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, invalid
	}
	request.Header.Set("Authorization", "Bearer "+req.Bearer)
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	responseOwned = true
	return response, nil
}

func validSCIMUserGetID(value string) bool {
	// Match http/scim_user_path.go's canonical resource segment without URL
	// decoding or allowing the reserved Search operation to become a target.
	if len(value) == 0 || len(value) > 128 || value == "." || value == ".." || value == ".search" {
		return false
	}
	for i := range len(value) {
		b := value[i]
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.IndexByte("-._~", b) >= 0) {
			return false
		}
	}
	return true
}

func validSCIMUserGetBearer(value string) bool {
	// http/credentials.go and go-scim/service.go share this opaque grammar.
	// Issued managed-token parsing and authentication belong to the native owner.
	if len(value) == 0 || len(value) > 8192 || value[0] == '=' {
		return false
	}
	padding := false
	for i := range len(value) {
		b := value[i]
		if b == '=' {
			padding = true
			continue
		}
		if padding || !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.IndexByte("-._~+/", b) >= 0) {
			return false
		}
	}
	return true
}
