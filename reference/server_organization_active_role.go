package reference

import organizationhttp "github.com/faustbrian/go-identity/http/organization"

func (s *Server) organizationActiveRoleHTTPReader(selected HTTPOrganizationConfiguration) (organizationhttp.ActiveRoleReader, error) {
	if !selected.MemberActiveRoleGet {
		return nil, nil
	}
	reader, err := (FeatureSet{state: s.state}).OrganizationActiveRoleDisplay()
	if err != nil {
		return nil, err
	}
	return reader, nil
}
