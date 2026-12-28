package identity

// SSODirectoryGenerationCloseOrganizationDeletionOperation selects the SSO
// owner's close of a deleted organization's open directory sync generation,
// run by the deployment's organization deletion service actor: archive has
// ended every SSO administrator's authority, so none can cancel it. It
// targets the generation as its record, with no user, advancing its version
// by one per transition. The descriptor grants no authority: the SSO owner
// authorizes the service actor and fences the pending organization deletion
// in the Work.
func SSODirectoryGenerationCloseOrganizationDeletionOperation() FeatureOperation {
	return FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-generation-close.organization-deletion",
		SchemaID: "sso-directory-sync-generation-close-organization-deletion-v1", SchemaVersion: 1,
		RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord, VersionPolicy: FeatureVersionSequential}
}
