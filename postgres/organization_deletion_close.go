package postgres

import identity "github.com/faustbrian/go-identity"

// OrganizationResource is the exact current-authorization resource for one
// organization. A user, anonymous flow or tenant resource cannot substitute
// for it.
const OrganizationResource = "organization"

const (
	organizationDeletionCloseID      = "organization.deletion.close"
	organizationDeletionClosedEvent  = "organization.deletion-closed.v1"
	organizationDeletionCloseSubject = "organization"
)

// OrganizationDeletionCloseRegistration identifies the organization owner's
// terminal closure of an admitted deletion. It is a record-subject command of
// a deployment service account: no user is its subject and no session
// authorizes it. The single closure event carries whether the organization
// was deleted or stayed archived under a hold. Registration grants no
// operator authority, deletion or waiver.
func OrganizationDeletionCloseRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1},
		Operation: identity.FeatureOperation{Owner: "organization", OperationID: organizationDeletionCloseID,
			SchemaID: "organization-deletion-closure", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectRecord},
	}
}

func organizationDeletionCloseRecordEvent(reg FeatureRegistration) string {
	if reg == OrganizationDeletionCloseRegistration() {
		return organizationDeletionClosedEvent
	}
	return ""
}
