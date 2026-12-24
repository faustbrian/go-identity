package identity

// OrganizationDeletionClosedEvent is the single lifecycle event of an
// organization deletion closure, for both the deleted and the held-archived
// outcome. It is the plain kernel event shape: subject type "organization",
// subject ID the organization, and its version before and after. The outcome
// itself lives in the owner's closure record and audit.
const OrganizationDeletionClosedEvent = "organization.deletion-closed.v1"

// OrganizationDeletionCloseOperation selects the organization owner's terminal
// closure of an admitted deletion. It targets the organization record, never a
// user or anonymous flow: a deployment service account issues it without a
// session, and the owner must re-check the cascade, hold and consumer
// acknowledgements atomically. The descriptor grants no authority, deletion or
// waiver.
func OrganizationDeletionCloseOperation() FeatureOperation {
	return FeatureOperation{Owner: "organization", OperationID: "organization.deletion.close", SchemaID: "organization-deletion-closure", SchemaVersion: 1,
		RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord}
}
