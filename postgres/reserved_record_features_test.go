package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Every record feature owns its operation ID and schema: only its exact
// registration is accepted. The generic-owner aliases, which the generic
// same-owner rule would otherwise admit, are refused, as are the other
// subject, owner, contract and policy aliases.
func TestReservedRecordFeaturesRefuseAliases(t *testing.T) {
	features := recordFeatures()
	if len(features) != 11 {
		t.Fatal("record feature table changed size; reserve the new registration", len(features))
	}
	for _, f := range features {
		reg := f.registration
		if reg.Operation.SubjectRequirement != identity.FeatureSubjectRecord || f.event == "" || recordFeatureEvent(reg) != f.event || !featureContributorOwns(reg.Contributor, reg.Operation) {
			t.Fatal(reg.Operation.OperationID, "exact record registration not owned with its event")
		}
		// genericOwner is the contributor the generic same-owner rule admits.
		genericOwner := func(r *FeatureRegistration) {
			r.Operation.SubjectRequirement = identity.FeatureSubjectUser
			r.Contributor = ContributorDescriptor{Owner: r.Operation.Owner + "/postgres", ContractID: "identity.alias", Version: 1}
		}
		for name, change := range map[string]func(*FeatureRegistration){
			"generic owner, user subject": genericOwner,
			"generic owner, other operation": func(r *FeatureRegistration) {
				genericOwner(r)
				r.Operation.OperationID += "-alias"
			},
			"generic owner, other schema": func(r *FeatureRegistration) {
				genericOwner(r)
				r.Operation.SchemaID += "-alias"
			},
			"other contract":   func(r *FeatureRegistration) { r.Contributor.ContractID = "identity.other" },
			"other owner":      func(r *FeatureRegistration) { r.Contributor.Owner += "-alias" },
			"anonymous flow":   func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow },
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
