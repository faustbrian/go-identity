package identity

// HIBPConfigurationChangeOperation identifies the exact native transition of
// one provisioned HIBP profile to a reviewed concrete Client configuration.
// A version label, event or receipt alone never grants current provider access.
func HIBPConfigurationChangeOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/risk/hibp", OperationID: "identity.risk.hibp-configuration-change", SchemaID: "hibp-configuration-change-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord}
}
