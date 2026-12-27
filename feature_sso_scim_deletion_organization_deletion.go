package identity

// SSOSCIMDeletionOrganizationDeletionOperation selects the SSO owner's
// acknowledgement of a deleted organization's SCIM connection deletion, run
// by the deployment's organization deletion service actor instead of an SSO
// administrator. It targets the SCIM connection as its record, with no user,
// at the connection's unchanged deletion-pending version: SSO retires the
// connection's directory source, or seals that none exists, and returns the
// same signed retirement proof the administrator's acknowledgement does.
// The descriptor grants no authority: the SSO owner authorizes the service
// actor and fences the pending organization deletion in the Work.
func SSOSCIMDeletionOrganizationDeletionOperation() FeatureOperation {
	return FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion-acknowledge.organization-deletion",
		SchemaID: "sso-directory-sync-scim-deletion-ack-organization-deletion-v1", SchemaVersion: 1,
		RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord, VersionPolicy: FeatureVersionUnchanged}
}
