package passwordpostgres

import identity "github.com/faustbrian/go-identity"

const organizationDeleteAction = "identity.organization.delete"

// The distinct preparation schema cannot borrow archive/restore framing. This
// selects only original self-action proof custody; the organization owner must
// separately authorize and retain its exact deletion plan before any mutation.
func organizationDeletePrimaryOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "organization", OperationID: organizationDeleteAction, SchemaID: "organization-deletion", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}
