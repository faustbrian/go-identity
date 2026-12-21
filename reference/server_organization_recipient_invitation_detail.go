package reference

import organizationhttp "github.com/faustbrian/go-identity/http/organization"

func (s *Server) organizationRecipientInvitationDetailHTTPReader(selected HTTPOrganizationConfiguration) (organizationhttp.RecipientInvitationDetailReader, error) {
	if !selected.RecipientInvitationDetails {
		return nil, nil
	}
	reader, err := (FeatureSet{state: s.state}).OrganizationRecipientInvitationDetails()
	if err != nil {
		return nil, err
	}
	return reader, nil
}
