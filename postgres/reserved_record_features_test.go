package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// The risk policy, HIBP and captcha site record features own their operation
// IDs and schemas: only the exact registration is accepted, and no subject,
// owner, contract, operation or schema alias can claim them as an ordinary
// feature.
func TestReservedRecordFeaturesRefuseAliases(t *testing.T) {
	for _, reg := range reservedRecordFeatures() {
		if !featureContributorOwns(reg.Contributor, reg.Operation) || recordFeatureEvent(reg) == "" {
			t.Fatal(reg.Operation.OperationID, "exact registration refused")
		}
		for name, change := range map[string]func(*FeatureRegistration){
			"other contract":   func(r *FeatureRegistration) { r.Contributor.ContractID = "identity.risk.other" },
			"other owner":      func(r *FeatureRegistration) { r.Contributor.Owner = "identity/postgres" },
			"user subject":     func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectUser },
			"anonymous flow":   func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow },
			"other operation":  func(r *FeatureRegistration) { r.Operation.OperationID += "-alias" },
			"other schema":     func(r *FeatureRegistration) { r.Operation.SchemaID += "-alias" },
			"schema version":   func(r *FeatureRegistration) { r.Operation.SchemaVersion++ },
			"omitted record":   func(r *FeatureRegistration) { r.Operation.RecordRequirement = identity.FeatureRecordOmitted },
			"snapshot version": func(r *FeatureRegistration) { r.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport },
		} {
			changed := reg
			change(&changed)
			if featureContributorOwns(changed.Contributor, changed.Operation) {
				t.Fatal(reg.Operation.OperationID, name, "acquired a reserved record feature")
			}
		}
	}
}
