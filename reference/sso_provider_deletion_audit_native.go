package reference

import (
	"net/netip"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// nativeAuditOperator composes the existing native audit acknowledgement
// and application owners for an independently authenticated operator. policy
// and signing are trusted graph selection, never request-selected authority.
// The original tenant, organization, consumer contracts, request custody and
// cascade lifetime remain owned by the selected pending-deletion service.
func (s *ssoProviderDeletionState) nativeAuditOperator(a organization.Authentication, network netip.Addr, policy ssopg.ProviderDeleteAuthorization, signing ssopg.ProviderDeletionAuditAcknowledgementConfig) (*ssopg.ProviderService, error) {
	native, err := s.nativeDeletionOperator(a, network, policy)
	if err != nil {
		return nil, err
	}
	native, err = native.WithProviderDeletionAuditAcknowledgement(signing)
	if err != nil {
		return nil, err
	}
	return native.WithProviderDeletionAuditConsumerApplication()
}

func (s *ssoProviderDeletionState) nativeDeletionOperator(a organization.Authentication, network netip.Addr, policy ssopg.ProviderDeleteAuthorization) (*ssopg.ProviderService, error) {
	if s == nil || a.TenantID != s.scope.TenantID || !network.IsValid() || nilServerDependency(policy) {
		return nil, sso.ErrForbidden
	}
	// This input is an independent native bearer, not the browser cookie
	// carrier. Native admission authenticates it again on every operation.
	native, err := ssopg.NewProviderService(s.pool, s.provider, a, network.String())
	if err != nil {
		return nil, err
	}
	native, err = native.ForOrganization(s.scope.OrganizationID)
	if err != nil {
		return nil, err
	}
	deletion := s.scope.Deletion
	deletion.Authorization = policy
	// Scope a copy so downstream current policy never changes browser admission.
	return native.WithProviderDeletion(deletion)
}
