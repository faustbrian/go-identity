package postgres

import identity "github.com/faustbrian/go-identity"

const (
	// ssoSCIMDeletionAcknowledgedEvent is the SSO acknowledgement's lifecycle
	// event, the same for the administrator's and the service actor's.
	ssoSCIMDeletionAcknowledgedEvent = "sso.directory_sync.scim_deletion_acknowledged.v1"
	// ssoSCIMDeletionSubject is the acknowledgement's audit subject type, the
	// same as the administrator's: the connection's directory source.
	ssoSCIMDeletionSubject = "directory_sync"
)

// SSOSCIMDeletionOrganizationDeletionRegistration selects the SSO owner's
// service-actor contributor for identity's
// SSOSCIMDeletionOrganizationDeletionOperation: SSO's acknowledgement of a
// deleted organization's SCIM connection deletion, recorded against the
// connection at its unchanged version with the administrator's
// acknowledgement event. Registration grants no authority: the SSO owner
// authorizes its service actor and fences the pending organization deletion
// in the Work.
func SSOSCIMDeletionOrganizationDeletionRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation:   identity.SSOSCIMDeletionOrganizationDeletionOperation(),
		Contributor: ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-scim-deletion-acknowledge.organization-deletion", Version: 1},
	}
}
