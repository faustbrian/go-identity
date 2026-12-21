package organizationhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func activeRoleDisplay(t *testing.T, selected bool) (session.SessionSpec, organization.ActiveRoleSummary) {
	t.Helper()
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority := session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")}
	if selected {
		key, err := organization.OrganizationSessionScope("tenant-a", "organization-a")
		if err != nil {
			t.Fatal(err)
		}
		authority.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: key, Version: 7}}
		authority.ActiveOrganizationID = "organization-a"
	}
	snapshot, err := session.NewAuthoritySnapshot(authority)
	if err != nil {
		t.Fatal(err)
	}
	source := session.SessionSpec{SessionID: "session-a", Version: 3, TenantID: "tenant-a", UserID: "user-a", Authority: snapshot}
	result := organization.ActiveRoleSummary{SessionID: "session-a", SessionVersion: 3, Selected: selected}
	if selected {
		result.StaticRole = organization.StaticRoleDescriptor{TenantID: "tenant-a", OrganizationID: "organization-a", Role: organization.RoleMember, PolicyID: "deployed-policy", PolicyVersion: 2}
		result.OrganizationVersion, result.MemberVersion, result.MemberAuthorizationVersion = 7, 4, 5
		result.DynamicPolicyVersion, result.TeamBindingsVersion = 1, 1
		result.DynamicRoles = []organization.DynamicRole{{TenantID: "tenant-a", OrganizationID: "organization-a", ID: "reader", Name: "Reader", Version: 8, Statements: []organization.RoleStatement{
			{PermissionID: "document.read", ResourceID: "document-a", Effect: authorization.Allow},
			{PermissionID: "document.read", ResourceID: "document-b", Effect: authorization.Deny},
		}}}
	}
	return source, result
}

func TestActiveRoleDisplayPreservesResourceEffectsAndEpochs(t *testing.T) {
	source, result := activeRoleDisplay(t, true)
	out, err := projectActiveRoleSummary(source, result)
	if err != nil || !out.Selected || out.Role == nil {
		t.Fatal("selected display unavailable", err)
	}
	role := out.Role
	if role.OrganizationID != "organization-a" || role.StaticRole.Role != organization.RoleMember || role.StaticRole.PolicyID != "deployed-policy" || role.StaticRole.PolicyVersion != 2 || role.OrganizationVersion != 7 || role.MemberVersion != 4 || role.MemberAuthorizationVersion != 5 || role.DynamicPolicyVersion != 1 || role.TeamBindingsVersion != 1 {
		t.Fatal("display lost its scoped role or epochs")
	}
	statements := role.DynamicRoles[0].Statements
	if statements[0].ResourceID != "document-a" || statements[0].Effect != "allow" || statements[1].ResourceID != "document-b" || statements[1].Effect != "deny" {
		t.Fatal("resource-scoped effects were flattened")
	}
	result.DynamicRoles[0].Statements[0].PermissionID = "changed"
	if statements[0].PermissionID != "document.read" {
		t.Fatal("display retained borrowed statements")
	}
	wire, err := json.Marshal(out)
	if err != nil || strings.Contains(string(wire), "session-a") || strings.Contains(string(wire), "sessionID") || strings.Contains(string(wire), "permissions") {
		t.Fatal("display leaked custody or invented grants", err)
	}
}

type activeRoleErrorOwner struct {
	summary organization.ActiveRoleSummary
	err     error
}

func (o activeRoleErrorOwner) GetActiveRole(context.Context, organization.ActiveOrganizationReadRequest) (organization.ActiveRoleSummary, error) {
	return o.summary, o.err
}

func TestActiveRoleNativeDenialDisclosesNoDisplay(t *testing.T) {
	_, summary := activeRoleDisplay(t, true)
	for _, tc := range []struct {
		err    error
		status int
		body   string
	}{
		{organization.ErrForbidden, http.StatusForbidden, `{"error":"forbidden"}`},
		{organization.ErrInvalidInput, http.StatusBadRequest, `{"error":"invalid_request"}`},
		{organization.ErrUnavailable, http.StatusServiceUnavailable, `{"error":"unavailable"}`},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/organization/member/active-role-get", nil)
		handleActiveRole(Config{ActiveRole: activeRoleErrorOwner{summary: summary, err: tc.err}}, w, r, &requestInput{})
		if w.Code != tc.status || strings.TrimSpace(w.Body.String()) != tc.body {
			t.Fatal("native failure disclosed a partial role summary", w.Code, w.Body.String())
		}
	}
}

func TestActiveRoleDisplayExplicitNone(t *testing.T) {
	source, result := activeRoleDisplay(t, false)
	out, err := projectActiveRoleSummary(source, result)
	wire, marshalErr := json.Marshal(out)
	if err != nil || marshalErr != nil || string(wire) != `{"selected":false,"role":null}` {
		t.Fatal("none is not explicit", string(wire), err)
	}
}

func TestActiveRoleDisplayBoundsAndEmptyDynamicRoles(t *testing.T) {
	source, summary := activeRoleDisplay(t, true)
	summary.DynamicRoles, summary.DynamicPolicyVersion, summary.TeamBindingsVersion = nil, 0, 0
	out, err := projectActiveRoleSummary(source, summary)
	if err != nil || out.Role == nil || out.Role.DynamicRoles == nil || len(out.Role.DynamicRoles) != 0 {
		t.Fatal("static-only display must retain an empty custom-role array", err)
	}
	summary.DynamicPolicyVersion = 1
	for i := 0; i < 31; i++ {
		role := organization.DynamicRole{TenantID: "tenant-a", OrganizationID: "organization-a", ID: organization.ID(fmt.Sprintf("reader-%02d", i)), Name: "Reader", Version: 1}
		if i < 2 {
			for j := 0; j < 64; j++ {
				role.Statements = append(role.Statements, organization.RoleStatement{PermissionID: "document.read", ResourceID: authorization.ResourceID(fmt.Sprintf("document-%03d", i*64+j)), Effect: authorization.Deny})
			}
		}
		summary.DynamicRoles = append(summary.DynamicRoles, role)
	}
	out, err = projectActiveRoleSummary(source, summary)
	if err != nil || out.Role == nil || len(out.Role.DynamicRoles) != 31 || len(out.Role.DynamicRoles[0].Statements) != 64 || len(out.Role.DynamicRoles[1].Statements) != 64 {
		t.Fatal("32 role identities and 128 exact statements must not be truncated", err)
	}
	summary.DynamicRoles[2].Statements = []organization.RoleStatement{{PermissionID: "document.read", ResourceID: "overflow", Effect: authorization.Allow}}
	if out, err = projectActiveRoleSummary(source, summary); !errors.Is(err, identityhttp.ErrUnavailable) || out.Selected || out.Role != nil {
		t.Fatal("129 statements must not disclose a truncated display", err)
	}
}

func TestActiveRoleDisplayRejectsUnboundOrPartialOutput(t *testing.T) {
	cases := map[string]func(*organization.ActiveRoleSummary){
		"other-session":           func(v *organization.ActiveRoleSummary) { v.SessionID = "other" },
		"stale-session":           func(v *organization.ActiveRoleSummary) { v.SessionVersion++ },
		"missing-selection":       func(v *organization.ActiveRoleSummary) { v.Selected = false },
		"foreign-tenant":          func(v *organization.ActiveRoleSummary) { v.StaticRole.TenantID = "other" },
		"foreign-organization":    func(v *organization.ActiveRoleSummary) { v.StaticRole.OrganizationID = "other" },
		"stale-organization":      func(v *organization.ActiveRoleSummary) { v.OrganizationVersion++ },
		"missing-policy":          func(v *organization.ActiveRoleSummary) { v.StaticRole.PolicyID = "" },
		"missing-member-epoch":    func(v *organization.ActiveRoleSummary) { v.MemberAuthorizationVersion = 0 },
		"foreign-role":            func(v *organization.ActiveRoleSummary) { v.DynamicRoles[0].OrganizationID = "other" },
		"invalid-effect":          func(v *organization.ActiveRoleSummary) { v.DynamicRoles[0].Statements[0].Effect = 0 },
		"duplicate-roles":         func(v *organization.ActiveRoleSummary) { v.DynamicRoles = append(v.DynamicRoles, v.DynamicRoles[0]) },
		"role-overflow":           func(v *organization.ActiveRoleSummary) { v.DynamicRoles = make([]organization.DynamicRole, 32) },
		"disabled-dynamic-policy": func(v *organization.ActiveRoleSummary) { v.DynamicPolicyVersion = 0 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			source, result := activeRoleDisplay(t, true)
			change(&result)
			out, err := projectActiveRoleSummary(source, result)
			if !errors.Is(err, identityhttp.ErrUnavailable) || out.Selected || out.Role != nil {
				t.Fatal("invalid summary disclosed partial output", err)
			}
		})
	}
	for _, change := range []func(*organization.ActiveRoleSummary){
		func(v *organization.ActiveRoleSummary) { v.MemberVersion = 1 },
		func(v *organization.ActiveRoleSummary) { v.DynamicRoles = []organization.DynamicRole{{}} },
	} {
		source, result := activeRoleDisplay(t, false)
		change(&result)
		if _, err := projectActiveRoleSummary(source, result); !errors.Is(err, identityhttp.ErrUnavailable) {
			t.Fatal("unselected summary retained role data")
		}
	}
}
