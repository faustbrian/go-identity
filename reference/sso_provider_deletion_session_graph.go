package reference

import (
	identity "github.com/faustbrian/go-identity"
)

func validateSSOProviderDeletionSessionSelection(c StoreConfiguration, n *SSOProviderDeletionConfiguration) error {
	if n.Session == nil && n.SessionProviderID == "" {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion_session"}
	if n.Session == nil || !validDirectorySelector(string(n.SessionProviderID)) || !validSSOProviderDeletionSessionSigning(*n.Session) {
		return invalid
	}
	matches := 0
	if oidc := c.EnterpriseOIDC; oidc != nil && oidc.Login.TenantID == n.TenantID {
		for _, profile := range oidc.Login.Profiles {
			if profile.ProviderID == n.SessionProviderID && string(profile.OrganizationID) == n.OrganizationID {
				matches++
			}
		}
	}
	if oauth := c.EnterpriseOAuth2; oauth != nil && oauth.Login.TenantID == n.TenantID &&
		oauth.Profile.ProviderID == n.SessionProviderID && string(oauth.Profile.OrganizationID) == n.OrganizationID {
		matches++
	}
	if matches != 1 {
		return invalid
	}
	return nil
}

func composeSSOProviderDeletionSessionGraph(c StoreConfiguration, owner *ssoProviderDeletionState, oidc *enterpriseOIDCState, oauth *enterpriseOAuth2State) (*ssoProviderDeletionSessionState, error) {
	if c.SSOProviderDeletion == nil || c.SSOProviderDeletion.Session == nil {
		return nil, nil
	}
	if err := validateSSOProviderDeletionSessionSelection(c, c.SSOProviderDeletion); err != nil {
		return nil, err
	}
	if owner == nil || owner.scope.Session == nil {
		return nil, identity.InvalidInputError{Field: "reference_sso_provider_deletion_session"}
	}
	scope := owner.scope
	if oidc != nil && oidc.tenant == scope.TenantID && string(oidc.profile.OrganizationID) == scope.OrganizationID && oidc.profile.ProviderID == scope.SessionProviderID {
		return composeSSOProviderDeletionSession(scope.Session, owner, oidc.start)
	}
	if oauth != nil && oauth.tenant == scope.TenantID && string(oauth.profile.OrganizationID) == scope.OrganizationID && oauth.profile.ProviderID == scope.SessionProviderID {
		return composeSSOProviderDeletionSession(scope.Session, owner, oauth.start)
	}
	return nil, identity.InvalidInputError{Field: "reference_sso_provider_deletion_session"}
}

// SSOProviderDeletionSession returns the explicitly selected Go-only session
// continuation without I/O. Initialization and the original graph lifetime are
// checked on every operation; no late request can select browser source history.
func (f FeatureSet) SSOProviderDeletionSession() (*SSOProviderDeletionSessionService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		f.state.mu.Unlock()
		return nil, identity.UnavailableError{}
	}
	selected := f.state.features.ssoProviderDeletionSession
	f.state.mu.Unlock()
	return newSSOProviderDeletionSessionService(f.state, selected)
}
