package organizationhttp

import (
	"context"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// ActiveRoleReader owns the exact current session's non-authorizing role display.
// Its native GetActiveRole policy, membership, selection and final epoch fences
// remain mandatory. Calls honor ctx and support concurrent independent reads.
type ActiveRoleReader interface {
	GetActiveRole(context.Context, organization.ActiveOrganizationReadRequest) (organization.ActiveRoleSummary, error)
}

// StaticRoleView identifies the existing static role and deployed policy, not
// persisted custom-role metadata or an implicit application permission list.
type StaticRoleView struct {
	Role          organization.Role `json:"role"`
	PolicyID      string            `json:"policyID"`
	PolicyVersion uint64            `json:"policyVersion"`
}

// ActiveRoleView is scoped display metadata, not permission decisions or a
// reusable authority lease. Statements preserve exact resources and effects;
// binding-source provenance is not inferred. DynamicRoles is always an array.
type ActiveRoleView struct {
	OrganizationID             organization.ID   `json:"organizationID"`
	StaticRole                 StaticRoleView    `json:"staticRole"`
	DynamicRoles               []DynamicRoleView `json:"dynamicRoles"`
	OrganizationVersion        uint64            `json:"organizationVersion"`
	MemberVersion              uint64            `json:"memberVersion"`
	MemberAuthorizationVersion uint64            `json:"memberAuthorizationVersion"`
	DynamicPolicyVersion       uint64            `json:"dynamicPolicyVersion"`
	TeamBindingsVersion        uint64            `json:"teamBindingsVersion"`
}

// ActiveRoleResponse distinguishes an unselected session's explicit none from
// denied or unavailable authority. Role is null exactly when Selected is false.
type ActiveRoleResponse struct {
	Selected bool            `json:"selected"`
	Role     *ActiveRoleView `json:"role"`
}

func projectActiveRoleSummary(source session.SessionSpec, result organization.ActiveRoleSummary) (ActiveRoleResponse, error) {
	var zero ActiveRoleResponse
	if result.SessionID != source.SessionID || result.SessionVersion != source.Version {
		return zero, identityhttp.ErrUnavailable
	}
	authority, err := source.Authority.Bindings()
	if err != nil || result.Selected != authority.Organization.Present {
		return zero, identityhttp.ErrUnavailable
	}
	if !result.Selected {
		if result.StaticRole != (organization.StaticRoleDescriptor{}) || len(result.DynamicRoles) != 0 || result.OrganizationVersion != 0 || result.MemberVersion != 0 || result.MemberAuthorizationVersion != 0 || result.DynamicPolicyVersion != 0 || result.TeamBindingsVersion != 0 {
			return zero, identityhttp.ErrUnavailable
		}
		return zero, nil
	}
	static := result.StaticRole
	key, err := organization.OrganizationSessionScope(source.TenantID, static.OrganizationID)
	if err != nil || static.TenantID != source.TenantID || string(static.OrganizationID) != authority.ActiveOrganizationID || authority.Organization.Binding != (session.AuthorityBinding{ScopeKey: key, Version: result.OrganizationVersion}) {
		return zero, identityhttp.ErrUnavailable
	}
	if !static.Role.Valid() || !boundedID(static.PolicyID) || static.PolicyVersion == 0 {
		return zero, identityhttp.ErrUnavailable
	}
	if result.OrganizationVersion == 0 || result.MemberVersion == 0 || result.MemberAuthorizationVersion == 0 || len(result.DynamicRoles) > 31 || result.TeamBindingsVersion > 1 {
		return zero, identityhttp.ErrUnavailable
	}
	if result.DynamicPolicyVersion == 0 && (len(result.DynamicRoles) != 0 || result.TeamBindingsVersion != 0) {
		return zero, identityhttp.ErrUnavailable
	}
	scoped := &requestInput{auth: organization.Authentication{TenantID: source.TenantID}, org: static.OrganizationID}
	statements := 0
	for i, role := range result.DynamicRoles {
		if !validDynamicRoleMetadata(scoped, role) || i > 0 && result.DynamicRoles[i-1].ID >= role.ID {
			return zero, identityhttp.ErrUnavailable
		}
		statements += len(role.Statements)
		if statements > 128 {
			return zero, identityhttp.ErrUnavailable
		}
	}
	view := &ActiveRoleView{
		OrganizationID:      static.OrganizationID,
		StaticRole:          StaticRoleView{Role: static.Role, PolicyID: static.PolicyID, PolicyVersion: static.PolicyVersion},
		DynamicRoles:        make([]DynamicRoleView, len(result.DynamicRoles)),
		OrganizationVersion: result.OrganizationVersion, MemberVersion: result.MemberVersion,
		MemberAuthorizationVersion: result.MemberAuthorizationVersion,
		DynamicPolicyVersion:       result.DynamicPolicyVersion, TeamBindingsVersion: result.TeamBindingsVersion,
	}
	for i, role := range result.DynamicRoles {
		view.DynamicRoles[i] = projectDynamicRole(role)
	}
	return ActiveRoleResponse{Selected: true, Role: view}, nil
}

func handleActiveRole(c Config, w http.ResponseWriter, r *http.Request, in *requestInput) {
	out, err := c.ActiveRole.GetActiveRole(r.Context(), organization.ActiveOrganizationReadRequest{Authentication: in.auth, CorrelationID: in.correlation})
	if err != nil {
		status, code := domainFailure(err)
		reject(w, r, requestFailure{status: status, code: code})
		return
	}
	source, err := in.observed.Session.Bindings()
	if err != nil {
		reject(w, r, identityhttp.ErrUnavailable)
		return
	}
	response, err := projectActiveRoleSummary(source, out)
	if err != nil || r.Context().Err() != nil || in.observed.ValidateAt(c.Now()) != nil {
		reject(w, r, identityhttp.ErrUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, response)
}
