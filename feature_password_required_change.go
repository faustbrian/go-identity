package identity

// RequiredPasswordChangeOperation selects the change-only capability profile
// of the existing password-change owner. It accepts neither an ordinary session
// nor a relabeled reset/MFA proof. Native execution must consume the exact
// original short-lived browser-bound capability and replace its pending
// password generation atomically without issuing a session.
func RequiredPasswordChangeOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/password", OperationID: "identity.password.change", SchemaID: "password-required-change", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectUser}
}
