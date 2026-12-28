package postgres

import identity "github.com/faustbrian/go-identity"

// ssoDirectoryGenerationClosedEvent is the lifecycle event of each
// organization deletion close transition of a directory sync generation.
const ssoDirectoryGenerationClosedEvent = "sso.directory_sync.generation_closed.v1"

// SSODirectoryGenerationCloseOrganizationDeletionRegistration selects the
// SSO owner's service-actor contributor for identity's
// SSODirectoryGenerationCloseOrganizationDeletionOperation: one close
// transition of a deleted organization's directory sync generation, recorded
// against the generation at one version past its prior one. Registration
// grants no authority: the SSO owner authorizes its service actor and fences
// the pending organization deletion in the Work.
func SSODirectoryGenerationCloseOrganizationDeletionRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation:   identity.SSODirectoryGenerationCloseOrganizationDeletionOperation(),
		Contributor: ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-generation-close.organization-deletion", Version: 1},
	}
}
