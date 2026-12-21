package identity

// TenantDisableOperation selects the existing directory tenant's authoritative
// disable transition. It targets the tenant record, never a user or anonymous
// flow. The native directory owner must authenticate the service operator and
// current authority, then advance the expected tenant version atomically.
// This descriptor grants no permission, provisioning or cascade completion.
func TenantDisableOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/postgres", OperationID: "identity.tenant.disable", SchemaID: "tenant-disable-v1", SchemaVersion: 1,
		RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord}
}

// TenantRestoreOperation selects an explicitly authorized restore of an
// existing disabled directory tenant. Restore advances its version; it cannot
// revive an earlier validity snapshot or reset the tenant/global authority.
// The descriptor supplies no operator, tenant or database authority itself.
func TenantRestoreOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/postgres", OperationID: "identity.tenant.restore", SchemaID: "tenant-restore-v1", SchemaVersion: 1,
		RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord}
}
