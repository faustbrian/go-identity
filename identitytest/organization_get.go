package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OrganizationGetRequest selects one existing organization under the original
// caller's native session bearer. Client and Origin use OrganizationListRequest's
// canonical verified loopback TLS profile, restricted to HTTP/1. Bearer omits
// the Bearer prefix; an empty value explicitly selects an anonymous native
// rejection probe, never ambient cookies or substituted credentials.
//
// OrganizationID is the exact native 1..128-byte UTF-8 selector, excluding ASCII
// whitespace/controls and DEL. Other Unicode and punctuation are preserved,
// never trimmed, normalized or interpreted. This is a selector, not authority:
// current native authentication, membership and policy authorize every read.
// No tenant, user, role or membership override is accepted. Do not mutate input
// or client configuration while the request or response is in use.
type OrganizationGetRequest struct {
	Client         *http.Client
	Origin         string
	Bearer         string
	OrganizationID string
}

// Format withholds bearer, organization selection and client custody.
func (OrganizationGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationGetRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed credentials and selection.
func (OrganizationGetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_get_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (OrganizationGetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_get_serialization"}
}

// IdentitytestOrganizationGet sends one bodyless GET /v1/organization/get
// with exactly the original escaped organizationID and native bearer, or no
// credentials when Bearer is empty. It is unavailable outside tests. It never
// uses the caller's jar, adopts response cookies, sends Origin, CSRF or
// idempotency metadata, follows redirects, automatically retries, selects active
// organizations, interprets native authority or accesses storage.
//
// The original verified HTTPS response is returned unread and untranslated,
// including authorization denials and redirects. A nil error reports HTTP
// completion, not access or membership. The caller must interpret the native
// result and promptly close the body. Never log or serialize the response: its
// Request retains the bearer and organization selection.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections. It never changes caller-owned client
// or jar configuration or revokes the native session. Errors contain fixed text
// or original context errors, never URLs, credentials, IDs or response bodies.
func IdentitytestOrganizationGet(owner testing.TB, ctx context.Context, req OrganizationGetRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_get"}
	// This is exactly http/organization/decode.go:boundedID's boundary, shared
	// with the committed organization-update consumer; it does not trim Unicode.
	if !validOrganizationUpdateID(req.OrganizationID) {
		return nil, invalid
	}
	if req.Bearer != "" {
		if _, err := session.ParseToken(req.Bearer); err != nil {
			return nil, invalid
		}
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// Keep OrganizationList's single-request HTTP/1 transport custody; reject
	// protocol opt-ins before Clone initializes caller-owned configuration.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	endpoint.Path = "/v1/organization/get"
	endpoint.RawQuery = url.Values{"organizationID": {req.OrganizationID}}.Encode()
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	handedOff := false
	defer func() {
		if !handedOff {
			cancel()
			owned.CloseIdleConnections()
		}
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, invalid
	}
	if req.Bearer != "" {
		request.Header.Set("Authorization", "Bearer "+req.Bearer)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	handedOff = true
	return response, nil
}
