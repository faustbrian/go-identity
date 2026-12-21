package reference

import organizationhttp "github.com/faustbrian/go-identity/http/organization"

func (s *Server) organizationFieldsHTTPConfig(selected HTTPOrganizationConfiguration) (*organizationhttp.OrganizationFieldsConfig, error) {
	if !selected.OrganizationFields {
		return nil, nil
	}
	owner, err := (FeatureSet{state: s.state}).OrganizationFields()
	if err != nil {
		return nil, err
	}
	return &organizationhttp.OrganizationFieldsConfig{Service: owner, Profile: s.state.features.organization.fieldsProfile}, nil
}
