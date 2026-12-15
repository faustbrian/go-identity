package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OrganizationRoleStatement is one ordered native custom-role statement.
// PermissionID names a registered permission, ResourceID is an exact resource,
// and Effect is exactly "allow" or "deny". The server owns catalog membership,
// the canonical statement byte bound and current authorization. Statements
// never confer static organization-management authority.
type OrganizationRoleStatement struct {
	PermissionID string `json:"permissionID"`
	ResourceID   string `json:"resourceID"`
	Effect       string `json:"effect"`
}

// OrganizationRoleCreateRequest creates a caller-selected custom role at an
// exact positive, incrementable organization version. Client, Origin and Bearer
// follow OrganizationCreateRequest's verified loopback TLS and original bearer
// profile. RoleID must not be a static owner, administrator or member role.
// Name follows the native bounded name contract; Statements contain at most 64
// distinct ordered statements. Empty or nil statements send [] and grant nothing.
// Preserve the complete intent and original RequestKey for explicit retries.
// Do not mutate borrowed client configuration or statements during the call.
type OrganizationRoleCreateRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	OrganizationID      string
	RoleID              string
	OrganizationVersion uint64
	Name                string
	Statements          []OrganizationRoleStatement
	RequestKey          string
}

// Format omits bearer custody, request key and fixture intent.
func (OrganizationRoleCreateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationRoleCreateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed custody.
func (OrganizationRoleCreateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_role_create_serialization"}
}

// MarshalText denies implicit textual export of borrowed custody.
func (OrganizationRoleCreateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_role_create_serialization"}
}

// OrganizationRoleUpdateRequest replaces the complete name and ordered
// statements at exact positive, incrementable organization and role versions.
// It shares OrganizationRoleCreateRequest's original bearer, name, statement,
// client and RequestKey custody. Obtain both versions from native responses;
// an empty replacement grants nothing to existing bindings.
type OrganizationRoleUpdateRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	OrganizationID      string
	RoleID              string
	OrganizationVersion uint64
	RoleVersion         uint64
	Name                string
	Statements          []OrganizationRoleStatement
	RequestKey          string
}

// Format omits bearer custody, request key and replacement intent.
func (OrganizationRoleUpdateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationRoleUpdateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed custody.
func (OrganizationRoleUpdateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_role_update_serialization"}
}

// MarshalText denies implicit textual export of borrowed custody.
func (OrganizationRoleUpdateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_role_update_serialization"}
}

// OrganizationRoleDeleteRequest selects terminal native retirement at exact
// positive, incrementable organization and role versions. It shares organization
// creation's verified loopback TLS and original bearer profile. Retain the same
// selectors for a caller-initiated natural retry; no key or replacement is
// accepted. Only the server's original native history can establish prior
// success. An absent role never proves deletion, and its ID cannot be revived.
type OrganizationRoleDeleteRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	OrganizationID      string
	RoleID              string
	OrganizationVersion uint64
	RoleVersion         uint64
}

// Format omits bearer custody and exact historical selectors.
func (OrganizationRoleDeleteRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationRoleDeleteRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed custody.
func (OrganizationRoleDeleteRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_role_delete_serialization"}
}

// MarshalText denies implicit textual export of borrowed custody.
func (OrganizationRoleDeleteRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_role_delete_serialization"}
}

// IdentitytestOrganizationRoleCreate sends one keyed bearer-only POST to
// /v1/organization/role/create, without a prior role version. It is unavailable
// outside tests. The original response body is returned unread; a nil error
// means transport success, not a committed role or granted permission.
//
// All three role mutation helpers share organization creation's deadlines,
// independent IO and cleanup. They never use cookie/CSRF authority, redirect,
// automatically retry, renew authentication or access storage. The caller owns
// prompt body closure, created resources and shared-record/key coordination,
// and must not log the credential-bearing response Request. Server policy,
// authentication, exact-version checks and durable outcomes remain native-owned.
func IdentitytestOrganizationRoleCreate(owner testing.TB, ctx context.Context, req OrganizationRoleCreateRequest) (*http.Response, error) {
	body := organizationRoleMutationWire{OrganizationID: req.OrganizationID, RoleID: req.RoleID, OrganizationVersion: req.OrganizationVersion, Name: &req.Name, Statements: &req.Statements}
	return sendOrganizationRoleMutation(owner, ctx, req.Client, req.Origin, req.Bearer, req.RequestKey, "/v1/organization/role/create", body)
}

// IdentitytestOrganizationRoleUpdate sends one original-key bearer-only POST
// to /v1/organization/role/update with both exact versions and the complete
// ordered replacement. It preserves native conflict and denial responses and
// shares IdentitytestOrganizationRoleCreate's ownership and cleanup contract.
func IdentitytestOrganizationRoleUpdate(owner testing.TB, ctx context.Context, req OrganizationRoleUpdateRequest) (*http.Response, error) {
	body := organizationRoleMutationWire{OrganizationID: req.OrganizationID, RoleID: req.RoleID, OrganizationVersion: req.OrganizationVersion, RoleVersion: &req.RoleVersion, Name: &req.Name, Statements: &req.Statements}
	return sendOrganizationRoleMutation(owner, ctx, req.Client, req.Origin, req.Bearer, req.RequestKey, "/v1/organization/role/update", body)
}

// IdentitytestOrganizationRoleDelete sends one bearer-only POST to
// /v1/organization/role/delete with only the four native exact-version fields.
// It never sends Idempotency-Key or interprets missing state as success.
// It shares IdentitytestOrganizationRoleCreate's response ownership, original
// authority, cleanup, deadlines and no-redirect/no-automatic-retry contract.
func IdentitytestOrganizationRoleDelete(owner testing.TB, ctx context.Context, req OrganizationRoleDeleteRequest) (*http.Response, error) {
	body := organizationRoleMutationWire{OrganizationID: req.OrganizationID, RoleID: req.RoleID, OrganizationVersion: req.OrganizationVersion, RoleVersion: &req.RoleVersion}
	return sendOrganizationRoleMutation(owner, ctx, req.Client, req.Origin, req.Bearer, "", "/v1/organization/role/delete", body)
}

type organizationRoleMutationWire struct {
	OrganizationID      string                       `json:"organizationID"`
	RoleID              string                       `json:"roleID"`
	OrganizationVersion uint64                       `json:"organizationVersion"`
	RoleVersion         *uint64                      `json:"roleVersion,omitempty"`
	Name                *string                      `json:"name,omitempty"`
	Statements          *[]OrganizationRoleStatement `json:"statements,omitempty"`
}

func sendOrganizationRoleMutation(owner testing.TB, ctx context.Context, source *http.Client, originValue, bearer, key, path string, intent organizationRoleMutationWire) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_role_mutation"}
	if source == nil || !validOrganizationUpdateID(intent.OrganizationID) || !validOrganizationUpdateID(intent.RoleID) || intent.RoleID == "owner" || intent.RoleID == "administrator" || intent.RoleID == "member" || intent.OrganizationVersion == 0 || intent.OrganizationVersion == ^uint64(0) {
		return nil, invalid
	}
	if intent.RoleVersion != nil && (*intent.RoleVersion == 0 || *intent.RoleVersion == ^uint64(0)) {
		return nil, invalid
	}
	if intent.Name != nil && !validOrganizationRoleName(*intent.Name) {
		return nil, invalid
	}
	if intent.Statements != nil && !validOrganizationRoleStatements(*intent.Statements) {
		return nil, invalid
	}
	if intent.Statements != nil {
		statements := slices.Clone(*intent.Statements)
		if statements == nil {
			statements = []OrganizationRoleStatement{}
		}
		intent.Statements = &statements
	}
	if _, err := session.ParseToken(bearer); err != nil {
		return nil, invalid
	}
	if intent.Name != nil {
		if _, err := identity.NewIdempotencyKey([]byte(key)); err != nil {
			return nil, invalid
		}
	}
	origin, transport, err := validateVerifiedLoopbackClient(source, originValue)
	if err != nil {
		return nil, invalid
	}
	body, err := json.Marshal(intent)
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	if intent.Name != nil {
		return sendKeyedBearerPOST(owner, ctx, source, origin, transport, bearer, key, path, body)
	}
	ctx, cancel, client := newLoginClient(owner, ctx, source, transport)
	client.Jar = nil
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+bearer)
	// Reference's DeleteDynamicRole is naturally repeated and forbids keys;
	// no sent body may be automatically replayed after an uncertain result.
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

func validOrganizationRoleStatements(statements []OrganizationRoleStatement) bool {
	// http/organization.decodeRoleStatements bounds the ordered array to 64;
	// native Create/UpdateDynamicRoleOperationRequest rejects duplicate intent.
	if len(statements) > 64 {
		return false
	}
	seen := make(map[OrganizationRoleStatement]struct{}, len(statements))
	for _, statement := range statements {
		if !validOrganizationUpdateID(statement.PermissionID) || !validOrganizationUpdateID(statement.ResourceID) || strings.ContainsAny(statement.ResourceID, "*?") || statement.Effect != "allow" && statement.Effect != "deny" {
			return false
		}
		if _, duplicate := seen[statement]; duplicate {
			return false
		}
		seen[statement] = struct{}{}
	}
	return true
}

func validOrganizationRoleName(name string) bool {
	if name == "" || len(name) > 256 || !utf8.ValidString(name) || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if r < ' ' || r == 127 {
			return false
		}
	}
	return true
}
