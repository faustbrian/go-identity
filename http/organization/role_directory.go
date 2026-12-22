package organizationhttp

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// RoleDirectoryLister owns the catalog role.list page of static and custom
// roles. Current manager/session/role-read authority, the kind-tagged native
// cursor and deployed policy provenance remain native-owned. Calls honor ctx
// and concurrency; failures disclose no partial page.
type RoleDirectoryLister interface {
	ListRoleDirectory(context.Context, organization.RoleDirectoryRequest) (organization.RoleDirectoryPage, error)
}

// RoleDirectoryEntryView is exactly one of a static or a custom role, tagged by
// Kind ("static" or "dynamic"). Neither is an assignment or permission grant.
type RoleDirectoryEntryView struct {
	Kind    string           `json:"kind"`
	Static  *StaticRoleView  `json:"static,omitempty"`
	Dynamic *DynamicRoleView `json:"dynamic,omitempty"`
}

// RoleDirectoryResponse is one bounded page ordered static roles first, then
// custom roles by ID. PolicyID/PolicyVersion identify the deployed static
// policy. The opaque cursor and epochs grant no authority. Roles is always an
// array.
type RoleDirectoryResponse struct {
	OrganizationVersion uint64                   `json:"organizationVersion"`
	PolicyID            string                   `json:"policyID"`
	PolicyVersion       uint64                   `json:"policyVersion"`
	Roles               []RoleDirectoryEntryView `json:"roles"`
	NextCursor          string                   `json:"nextCursor,omitempty"`
}

const maximumRoleDirectoryCursor = 512

func (in *requestInput) readRoleDirectory() organization.RoleDirectoryRequest {
	return organization.RoleDirectoryRequest{Authentication: in.auth, OrganizationID: in.org, Cursor: organization.RoleDirectoryCursor(in.roleCursor), Limit: in.limit, CorrelationID: in.correlation}
}

func decodeRoleDirectoryQuery(in *requestInput, q url.Values) error {
	for key, values := range q {
		if len(values) != 1 || key != "organizationID" && key != "limit" && key != "cursor" {
			return identityhttp.ErrInvalidInput
		}
	}
	in.org = organization.ID(q.Get("organizationID"))
	if !boundedID(string(in.org)) || len(q["limit"]) != 1 {
		return identityhttp.ErrInvalidInput
	}
	limit := q.Get("limit")
	n, err := strconv.ParseUint(limit, 10, 32)
	if err != nil || n < 1 || n > 200 || strconv.FormatUint(n, 10) != limit {
		return identityhttp.ErrInvalidInput
	}
	in.limit = uint32(n)
	if cursor, ok := q["cursor"]; ok {
		if !validRoleDirectoryCursor(cursor[0]) {
			return identityhttp.ErrInvalidInput
		}
		in.roleCursor = cursor[0]
	}
	return nil
}

// The native cursor is printable ASCII of at most 512 bytes. Its structure and
// scope binding stay native; the transport only bounds what it forwards.
func validRoleDirectoryCursor(cursor string) bool {
	if cursor == "" || len(cursor) > maximumRoleDirectoryCursor {
		return false
	}
	for i := 0; i < len(cursor); i++ {
		if cursor[i] < ' ' || cursor[i] > '~' {
			return false
		}
	}
	return true
}

func roleDirectoryResponse(in *requestInput, page organization.RoleDirectoryPage) (any, error) {
	if page.OrganizationVersion == 0 || !boundedID(page.PolicyID) || page.PolicyVersion == 0 || len(page.Roles) > int(in.limit) ||
		page.NextCursor != "" && (len(page.Roles) != int(in.limit) || !validRoleDirectoryCursor(string(page.NextCursor))) {
		return nil, identityhttp.ErrUnavailable
	}
	out := RoleDirectoryResponse{OrganizationVersion: page.OrganizationVersion, PolicyID: page.PolicyID, PolicyVersion: page.PolicyVersion, Roles: make([]RoleDirectoryEntryView, len(page.Roles)), NextCursor: string(page.NextCursor)}
	lastKind, lastKey := organization.RoleDirectoryKind(0), ""
	for i, entry := range page.Roles {
		kind, key := entry.Kind(), ""
		switch kind {
		case organization.RoleDirectoryStatic:
			static, ok := entry.Static()
			if !ok || static.TenantID != in.auth.TenantID || static.OrganizationID != in.org || !static.Role.Valid() || static.PolicyID != page.PolicyID || static.PolicyVersion != page.PolicyVersion {
				return nil, identityhttp.ErrUnavailable
			}
			key = string(static.Role)
			out.Roles[i] = RoleDirectoryEntryView{Kind: "static", Static: &StaticRoleView{Role: static.Role, PolicyID: static.PolicyID, PolicyVersion: static.PolicyVersion}}
		case organization.RoleDirectoryDynamic:
			role, ok := entry.Dynamic()
			if !ok || !validDynamicRoleMetadata(in, role) {
				return nil, identityhttp.ErrUnavailable
			}
			key = string(role.ID)
			view := projectDynamicRole(role)
			out.Roles[i] = RoleDirectoryEntryView{Kind: "dynamic", Dynamic: &view}
		default:
			return nil, identityhttp.ErrUnavailable
		}
		if i > 0 && (kind < lastKind || kind == lastKind && key <= lastKey) {
			return nil, identityhttp.ErrUnavailable
		}
		lastKind, lastKey = kind, key
	}
	return out, nil
}

// roleDirectoryWire replaces only the role.list query and success contract of
// the shared operation definition; errors, security and responses stay shared.
func roleDirectoryWire() (*identityhttp.WireOperation, error) {
	base := operationWire(organization.ListDynamicRoles)
	var definition map[string]any
	if json.Unmarshal(base.Definition, &definition) != nil || definition == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	responses, ok := definition["responses"].(map[string]any)
	if !ok {
		return nil, identityhttp.ErrInvalidInput
	}
	ok200, ok := responses["200"].(map[string]any)
	if !ok {
		return nil, identityhttp.ErrInvalidInput
	}
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	id := map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	version := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0), "description": "Exact unsigned decimal integer, including the terminal durable version."}
	cursor := map[string]any{"type": "string", "minLength": 1, "maxLength": maximumRoleDirectoryCursor, "pattern": "^[ -~]+$", "description": "Opaque native continuation; return it unchanged. It is not a role ID, permission or snapshot."}
	statements := map[string]any{"type": "array", "maxItems": 64, "uniqueItems": true, "items": object([]string{"permissionID", "resourceID", "effect"}, map[string]any{"permissionID": id, "resourceID": id, "effect": map[string]any{"type": "string", "enum": []string{"allow", "deny"}}})}
	dynamic := object([]string{"id", "name", "version", "statements"}, map[string]any{"id": id, "name": map[string]any{"type": "string", "minLength": 1, "maxLength": 256}, "version": version, "statements": statements})
	static := object([]string{"role", "policyID", "policyVersion"}, map[string]any{"role": map[string]any{"type": "string", "enum": []string{"owner", "administrator", "member"}}, "policyID": id, "policyVersion": version})
	entry := map[string]any{"oneOf": []any{
		object([]string{"kind", "static"}, map[string]any{"kind": map[string]any{"const": "static"}, "static": static}),
		object([]string{"kind", "dynamic"}, map[string]any{"kind": map[string]any{"const": "dynamic"}, "dynamic": dynamic}),
	}}
	success := object([]string{"organizationVersion", "policyID", "policyVersion", "roles"}, map[string]any{"organizationVersion": version, "policyID": id, "policyVersion": version, "roles": map[string]any{"type": "array", "maxItems": 200, "items": entry}, "nextCursor": cursor})
	ok200["content"] = map[string]any{"application/json": map[string]any{"schema": success}}
	definition["parameters"] = []any{
		map[string]any{"name": "organizationID", "in": "query", "required": true, "schema": id},
		map[string]any{"name": "limit", "in": "query", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 200}, "description": "Required canonical unsigned decimal; no default, leading zeros, sign or exponent."},
		map[string]any{"name": "cursor", "in": "query", "required": false, "schema": cursor},
	}
	description, _ := definition["description"].(string)
	head, _, _ := strings.Cut(description, "Current native manager/role-read/session authority")
	definition["description"] = head + "Current native manager/role-read/session authority governs one bounded page of the organization's roles: the deployed static roles first, then custom roles by ID, each tagged by kind. Static entries name the closed role of the deployed policy (policyID/policyVersion), not a stored role, version or permission list. Custom statements preserve native order and explicit allow/deny effects; empty grants nothing. Assignments, effective permissions and arbitrary actor/tenant selection are not exposed. The opaque cursor is bound to the caller and organization; epochs and cursors are never grants. No partial page, cached allow, session refresh or post-dispatch authority renewal. "
	wire, err := json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	return &identityhttp.WireOperation{Definition: wire}, nil
}
