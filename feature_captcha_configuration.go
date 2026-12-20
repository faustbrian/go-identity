package identity

// CaptchaSiteConfigurationChangeOperation is the explicit native transition of
// one provisioned verifier configuration, never a caller-controlled HTTP edit.
func CaptchaSiteConfigurationChangeOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/risk/captcha", OperationID: "identity.risk.captcha-site-configuration-change", SchemaID: "captcha-site-configuration-change-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord}
}
