package organizationhttp

import (
	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// ActiveMemberResponse contains only safe membership fields or explicit none.
type ActiveMemberResponse struct {
	Selected   bool        `json:"selected"`
	Membership *MemberView `json:"membership"`
}

func activeMemberResponse(in *requestInput, result organization.ActiveMemberView) (ActiveMemberResponse, error) {
	var zero ActiveMemberResponse
	source, err := in.observed.Session.Bindings()
	if err != nil || result.SessionID != source.SessionID || result.SessionVersion != source.Version {
		return zero, identityhttp.ErrUnavailable
	}
	authority, err := source.Authority.Bindings()
	if err != nil || result.Selected != authority.Organization.Present {
		return zero, identityhttp.ErrUnavailable
	}
	if !result.Selected {
		if result.Member != (organization.Member{}) {
			return zero, identityhttp.ErrUnavailable
		}
		return zero, nil
	}
	m := result.Member
	key, err := organization.OrganizationSessionScope(source.TenantID, organization.ID(authority.ActiveOrganizationID))
	if err != nil || authority.Organization.Binding.ScopeKey != key || authority.Organization.Binding.Version == 0 || !m.Active || !m.Role.Valid() || m.UserID != source.UserID || m.TenantID != source.TenantID || string(m.OrganizationID) != authority.ActiveOrganizationID || m.Version == 0 || m.AuthorizationVersion == 0 {
		return zero, identityhttp.ErrUnavailable
	}
	return ActiveMemberResponse{Selected: true, Membership: &MemberView{UserID: m.UserID, Role: m.Role, Version: m.Version}}, nil
}
