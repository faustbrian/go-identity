package reference

import organizationhttp "github.com/faustbrian/go-identity/http/organization"

func (s *Server) organizationTeamFieldsHTTPConfig(selected HTTPOrganizationConfiguration) (*organizationhttp.TeamFieldsConfig, error) {
	if !selected.TeamFields {
		return nil, nil
	}
	owner, err := (FeatureSet{state: s.state}).OrganizationTeamFields()
	if err != nil {
		return nil, err
	}
	return &organizationhttp.TeamFieldsConfig{Service: owner, Profile: s.state.features.organization.teamFieldsProfile}, nil
}
