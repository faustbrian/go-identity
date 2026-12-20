package identity

// HIBPCacheResetOperation is the explicit native transition of one provisioned
// opaque HIBP profile's cache revision. The descriptor grants no reset authority.
func HIBPCacheResetOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/risk/hibp", OperationID: "identity.risk.hibp-cache-reset", SchemaID: "hibp-cache-reset-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord}
}
