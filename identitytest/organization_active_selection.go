package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OrganizationActiveSelection is an explicit set or clear intent for one
// session's active organization. Construct it with NewOrganizationActiveSelection
// or ClearOrganizationActiveSelection. Its zero value is invalid, not a clear.
// Selection never grants organization membership or changes another session.
type OrganizationActiveSelection struct {
	organizationID string
	clear          bool
}

// NewOrganizationActiveSelection retains an original, nonempty native
// organization ID without normalization. IDs are 1..128 UTF-8 bytes without
// ASCII whitespace, controls or DEL. Current server authentication, membership
// and organization status remain authoritative when the request is sent.
func NewOrganizationActiveSelection(organizationID string) (OrganizationActiveSelection, error) {
	if !validOrganizationUpdateID(organizationID) {
		return OrganizationActiveSelection{}, identity.InvalidInputError{Field: "organization_active_selection"}
	}
	return OrganizationActiveSelection{organizationID: organizationID}, nil
}

// ClearOrganizationActiveSelection explicitly selects JSON null for the exact
// bearer session's active organization. It does not leave an organization,
// revoke membership or clear other sessions' selections.
func ClearOrganizationActiveSelection() OrganizationActiveSelection {
	return OrganizationActiveSelection{clear: true}
}

// Format omits the original organization ID.
func (OrganizationActiveSelection) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationActiveSelection([REDACTED])")
}

// MarshalJSON denies implicit export of the original selection intent.
func (OrganizationActiveSelection) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_active_selection_serialization"}
}

// MarshalText denies implicit textual export of the original selection intent.
func (OrganizationActiveSelection) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_active_selection_serialization"}
}

// OrganizationActiveGetRequest reads only the original bearer's exact-session
// active organization. Client and Origin use OrganizationCreateRequest's
// verified canonical loopback TLS profile and cloned transport configuration.
// Bearer is an already-issued disposable native session token, without the
// Bearer prefix. No organization, actor, user or tenant override is accepted.
// The client must permit HTTP/1.1 without opting into HTTP/2. Do not mutate
// client configuration while the helper or response is in use.
type OrganizationActiveGetRequest struct {
	Client *http.Client
	Origin string
	Bearer string
}

// Format omits the original bearer and fixture data.
func (OrganizationActiveGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationActiveGetRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (OrganizationActiveGetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_active_get_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (OrganizationActiveGetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_active_get_serialization"}
}

// IdentitytestOrganizationActiveGet sends one bodyless, queryless GET to
// /v1/organization/active-get with only the original bearer. It is unavailable
// outside tests. It never uses cookies, CSRF, redirects, alternate authority,
// automatic retries, native storage or local selection/member shortcuts.
//
// The original response is returned unread and untouched, including denials
// and redirects. A nil error reports HTTP completion, not authorization or a
// selection. The caller must promptly close the body, interpret the native
// response and never log its credential-bearing Request. Parallel calls own
// independent IO and cloned-transport cleanup. Test cleanup closes the body,
// cancels remaining IO and closes only owned idle connections. Earlier context
// or client deadlines win over the eight-second bound, including body reads.
// Errors contain fixed text or original context errors, never transport details.
func IdentitytestOrganizationActiveGet(owner testing.TB, ctx context.Context, req OrganizationActiveGetRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_active_get"}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// Reject an opt-in to a different transport before Clone can initialize
	// that protocol on the caller's transport.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	// An owned, fresh HTTP/1 transport cannot inherit a multiplexed stream
	// retry policy for this bodyless lookup.
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/organization/active-get", nil)
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Authorization", "Bearer "+req.Bearer)
	response, err := client.Do(request)
	if err != nil {
		err = passwordLoginError(ctx)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

// OrganizationActiveSetRequest selects an explicit set or clear intent for the
// original bearer's exact session. Client, Origin and Bearer follow
// OrganizationActiveGetRequest. Selection must be explicitly constructed; its
// zero value is rejected rather than clearing a session by default. RequestKey
// is the original native idempotency key. Retain the same key and selection
// after uncertain IO; the helper never creates a key or retries automatically.
type OrganizationActiveSetRequest struct {
	Client     *http.Client
	Origin     string
	Bearer     string
	Selection  OrganizationActiveSelection
	RequestKey string
}

// Format omits the original bearer, request key and fixture data.
func (OrganizationActiveSetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationActiveSetRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (OrganizationActiveSetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_active_set_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (OrganizationActiveSetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_active_set_serialization"}
}

// IdentitytestOrganizationActiveSet sends one keyed POST to
// /v1/organization/active-set containing exactly organizationID as the original
// native ID or explicit JSON null. It uses no current-selection or membership
// shortcut: the server authenticates and authorizes every operation. It shares
// OrganizationActiveGet's unread native response, redacted errors, deadlines,
// cleanup and no-cookie/no-redirect behavior. It never replays a sent body.
// A nil error reports HTTP completion, not a committed selection change.
func IdentitytestOrganizationActiveSet(owner testing.TB, ctx context.Context, req OrganizationActiveSetRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_active_set"}
	selection := req.Selection
	if selection.clear && selection.organizationID != "" {
		return nil, invalid
	}
	if !selection.clear && !validOrganizationUpdateID(selection.organizationID) {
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
	var target *string
	if !selection.clear {
		target = &selection.organizationID
	}
	body, err := json.Marshal(struct {
		OrganizationID *string `json:"organizationID"`
	}{OrganizationID: target})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/organization/active-set", body)
}
