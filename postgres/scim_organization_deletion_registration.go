package postgres

import (
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// SCIMConnectionResource is the exact current-authorization resource for one
// SCIM connection a service actor deletes for an organization deletion.
const SCIMConnectionResource = "scim_connection"

// scimOrganizationDeletionOperationID reports whether id is exactly one of
// the SCIM organization deletion operations.
func scimOrganizationDeletionOperationID(id string) bool {
	for _, op := range identity.SCIMConnectionOrganizationDeletionOperations() {
		if op.OperationID == id {
			return true
		}
	}
	return false
}

// scimOrganizationDeletionSubject is the audit subject type of every SCIM
// organization deletion step: the connection being deleted.
const scimOrganizationDeletionSubject = "scim_connection"

// SCIMConnectionOrganizationDeletionDescriptor identifies the SCIM owner's
// service-actor contributor for the connection deletion cascade of a deleted
// organization.
func SCIMConnectionOrganizationDeletionDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion.organization-deletion", Version: 1}
}

// SCIMConnectionOrganizationDeletionRegistrations returns, in cascade order,
// the record-feature registrations of identity's
// SCIMConnectionOrganizationDeletionOperations with the SCIM owner's
// service-actor contributor. Each step records one lifecycle event against
// the connection, named scim.connection.organization_deletion.<step>.v1, and
// one audit whose event type is its operation. Registration grants no
// authority: the SCIM owner authorizes its service actor and fences the
// pending organization deletion in each step's Work.
func SCIMConnectionOrganizationDeletionRegistrations() []FeatureRegistration {
	ops := identity.SCIMConnectionOrganizationDeletionOperations()
	out := make([]FeatureRegistration, 0, len(ops))
	for _, op := range ops {
		out = append(out, FeatureRegistration{Operation: op, Contributor: SCIMConnectionOrganizationDeletionDescriptor()})
	}
	return out
}

// scimOrganizationDeletionEvent is the lifecycle event of one SCIM
// organization deletion step.
func scimOrganizationDeletionEvent(op identity.FeatureOperation) string {
	step := strings.TrimPrefix(op.OperationID, "identity.scim.connection-delete.organization-deletion.")
	return "scim.connection.organization_deletion." + strings.ReplaceAll(step, "-", "_") + ".v1"
}

// scimOrganizationDeletionRecordFeatures are the record-feature table rows of
// the SCIM organization deletion steps.
func scimOrganizationDeletionRecordFeatures() []recordFeature {
	var out []recordFeature
	for _, r := range SCIMConnectionOrganizationDeletionRegistrations() {
		out = append(out, recordFeature{registration: r, event: scimOrganizationDeletionEvent(r.Operation), subject: scimOrganizationDeletionSubject})
	}
	return out
}
