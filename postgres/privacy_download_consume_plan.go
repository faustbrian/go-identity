package postgres

import identity "github.com/faustbrian/go-identity"

const privacyDownloadConsumptionAudit = "identity.privacy_export.download"
const privacyDownloadConsumptionBaseProfile = "identity-privacy-download-consumption-v1"
const privacyDownloadConsumptionProofProfile = "identity-privacy-download-proof-v1"

// PrivacyExportDownloadOperation names the closed native command for a single
// download of an unchanged publication. Registration alone grants no content
// access, session authority or capability use.
func PrivacyExportDownloadOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/postgres", OperationID: privacyDownloadPurpose,
		SchemaID: privacyDownloadPurpose + ".native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
}

// PrivacyExportDownloadDescriptor is the exact native session participant for
// consumption. It is intentionally distinct from the issuance participant.
func PrivacyExportDownloadDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.privacy_export.download", Version: 1}
}

func privacyDownloadConsumptionSelected(f *FeatureRegistration) bool {
	return f != nil && f.Operation == PrivacyExportDownloadOperation()
}

func privacyDownloadAuditOnlySelected(f *FeatureRegistration) bool {
	return privacyDownloadIssuanceSelected(f) || privacyDownloadConsumptionSelected(f)
}

func validPrivacyDownloadConsumptionBinding(b identity.CommandBinding) bool {
	return privacyDownloadBinding(b, PrivacyExportDownloadOperation())
}

func validPrivacyDownloadConsumptionBase(b identity.CommandBinding, p CommandPlan) bool {
	return validPrivacyDownloadConsumptionBinding(b) && privacyDownloadConsumptionSelected(p.Feature) &&
		p.Feature.Contributor == PrivacyExportDownloadDescriptor() && p.CapabilityIssuance == nil &&
		validPrivacyDownloadAuditOnlyShape(p, privacyDownloadConsumptionAudit)
}

func validPrivacyDownloadConsumptionPlan(b identity.CommandBinding, p CommandPlan) bool {
	return validPrivacyDownloadConsumptionBase(b, p) && p.Capability != nil &&
		p.Capability.Purpose == privacyDownloadPurpose && validCapabilityConsumptionInput(*p.Capability) &&
		len(p.Contributors) == 4 && p.Contributors[3] == (ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1})
}
