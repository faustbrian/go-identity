package identity

// OAuthAccountSelectionContinuationOperation names only the native OAuth
// continuation consuming an actual committed account-set selection. The human
// actor remains the original account; UserID names the independently admitted
// selected account. This structural descriptor grants neither authority nor
// permission to change a grant. The existing same-human schema is unchanged.
func OAuthAccountSelectionContinuationOperation() FeatureOperation {
	return FeatureOperation{Owner: "oauth-server", OperationID: "identity.oauth-server.continue", SchemaID: "identity.oauth-server.continue.account-selection-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired}
}
