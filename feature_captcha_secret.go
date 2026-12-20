package identity

// CaptchaSiteSecretRotateOperation identifies the explicit provider-credential
// selection transition on one already provisioned native CAPTCHA site.
func CaptchaSiteSecretRotateOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/risk/captcha", OperationID: "identity.risk.captcha-site-secret-rotate", SchemaID: "captcha-site-secret-rotate-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord}
}
