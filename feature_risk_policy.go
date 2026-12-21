package identity

// RiskPolicyChangeOperation identifies the selected native transition of one
// provisioned tenant risk policy to its actual immutable successor. It does not
// rotate digest keys, provision credentials or grant policy selection authority.
func RiskPolicyChangeOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/risk", OperationID: "identity.risk.policy-change", SchemaID: "risk-policy-change-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord}
}
