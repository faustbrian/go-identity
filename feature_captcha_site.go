package identity

// CaptchaSiteDisableOperation identifies the opt-in native transition of one
// already provisioned site configuration. The site, not a human or anonymous
// flow, is the subject; the service account must be independently authorized.
// This descriptor neither provisions a site nor grants mutation authority.
func CaptchaSiteDisableOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/risk/captcha", OperationID: "identity.risk.captcha-site-disable", SchemaID: "captcha-site-disable-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord}
}
