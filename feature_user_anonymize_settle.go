package identity

// UserAnonymizedEvent is the single lifecycle event of a user anonymization
// settlement, for both the anonymized and the held outcome. It is the plain
// kernel event shape: subject type "user", subject ID the user, and the user
// version before and after. The outcome lives in the cascade and its audit.
const UserAnonymizedEvent = "identity.anonymized.v1"

// UserAnonymizeSettleOperation selects the identity owner's terminal settlement
// of one admitted anonymization cascade generation. It targets the user record
// and is issued by a deployment service account without a session; the owner
// rechecks the cascade, generation, user version, privacy epoch, legal hold,
// every frozen consumer's owner application and the export erasure state in
// the same transaction. The descriptor grants no authority or waiver.
func UserAnonymizeSettleOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/postgres", OperationID: "identity.user.anonymize-settle", SchemaID: "identity-user-anonymize-settlement", SchemaVersion: 1,
		RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord}
}
