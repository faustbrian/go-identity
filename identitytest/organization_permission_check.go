package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OrganizationPermissionCheckRequest selects one member-only effective custom-
// role decision at an exact organization policy epoch. Client and Origin use
// OrganizationGetRequest's canonical verified loopback TLS profile, restricted
// to HTTP/1. Bearer is the original caller's issued native session token without
// the Bearer prefix; an empty value explicitly selects an anonymous rejection
// probe, never ambient cookies.
//
// OrganizationID, Action, ResourceType and ResourceID are required native
// 1..128-byte UTF-8 bounded IDs without ASCII whitespace/controls or DEL. Action,
// ResourceType and ResourceID must be concrete: neither * nor ? is allowed.
// Values are escaped without trimming or normalization. OrganizationVersion is
// required and nonzero; the terminal uint64 epoch is valid for this read. No
// tenant, user, role, team, policy or active-organization override is accepted.
// The descriptor and epoch grant no authority: native authentication, current
// membership and role evaluation retain every authorization decision. Do not
// mutate the request or client configuration during the request or response.
type OrganizationPermissionCheckRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	OrganizationID      string
	OrganizationVersion uint64
	Action              string
	ResourceType        string
	ResourceID          string
}

// Format withholds bearer, permission selection and client custody.
func (OrganizationPermissionCheckRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationPermissionCheckRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed credentials and selection.
func (OrganizationPermissionCheckRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_permission_check_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (OrganizationPermissionCheckRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_permission_check_serialization"}
}

// IdentitytestOrganizationPermissionCheck sends one bodyless
// GET /v1/organization/permission-check with exactly the original escaped
// organizationID, canonical organizationVersion, action, resourceType and
// resourceID, using only the original bearer or no credentials when empty.
// It is unavailable outside tests. It never uses the caller's jar, adopts
// response cookies, sends Origin, CSRF or idempotency metadata, follows
// redirects, retries, changes assignments or accesses native storage.
//
// The original verified HTTPS response is returned unread and untranslated,
// including allow, deny, errors and redirects. A nil error means HTTP completed,
// not that access was allowed. A decision is a current native observation, not
// a token, cached authority or access lease; subsequent role changes require a
// new observation at their exact epoch. The caller must interpret the native
// response and promptly close its body. Never log or serialize the response:
// its Request retains bearer and permission-selector custody.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections; it never changes caller-owned client
// or jar configuration or revokes the native session. Errors contain fixed text
// or original context errors, never URLs, credentials, IDs or response bodies.
func IdentitytestOrganizationPermissionCheck(owner testing.TB, ctx context.Context, req OrganizationPermissionCheckRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_permission_check"}
	// Match http/organization/permission_check.go's closed concrete descriptor
	// and read epoch, not mutation validation that requires a successor epoch.
	if !validOrganizationUpdateID(req.OrganizationID) || req.OrganizationVersion == 0 ||
		!validOrganizationUpdateID(req.Action) || !validOrganizationUpdateID(req.ResourceType) || !validOrganizationUpdateID(req.ResourceID) ||
		strings.ContainsAny(req.Action+req.ResourceType+req.ResourceID, "*?") {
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
	// Preserve OrganizationGet's single-request HTTP/1 custody. Reject protocol
	// opt-ins before Clone initializes any caller-owned transport state.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	query := url.Values{
		"organizationID": {req.OrganizationID}, "organizationVersion": {strconv.FormatUint(req.OrganizationVersion, 10)},
		"action": {req.Action}, "resourceType": {req.ResourceType}, "resourceID": {req.ResourceID},
	}
	endpoint.Path, endpoint.RawQuery = "/v1/organization/permission-check", query.Encode()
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
