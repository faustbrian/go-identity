package mfapostgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestOrganizationDeletionActionFactorScopeRemainsExactSelf(t *testing.T) {
	s, _ := actionFactorFixture(t, false)
	s.Operation = identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.delete", SchemaID: "organization-deletion", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	registration := kernel.FeatureRegistration{Operation: s.Operation, Contributor: kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}}
	subjects, err := actionPrimaryFactorSubjects(s, registration, 7, 7)
	if err != nil || len(subjects) != 1 || subjects[0].user != s.Binding.UserID || subjects[0].version != 7 {
		t.Fatal("exact deletion-action factor scope denied", err)
	}
	for _, change := range []func(*identity.FeatureCommandSpec, *kernel.FeatureRegistration){
		func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration) { s.Binding.UserID = "foreign" },
		func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration) {
			s.Fields = append([]identity.FeatureField(nil), s.Fields...)
			s.Fields[1].Value.Uint64++
		},
		func(_ *identity.FeatureCommandSpec, r *kernel.FeatureRegistration) {
			r.Contributor.Owner = "identity/username/postgres"
		},
		func(s *identity.FeatureCommandSpec, r *kernel.FeatureRegistration) {
			s.Operation.SchemaID = "organization-lifecycle"
			s.Binding.SchemaID = s.Operation.SchemaID
			r.Operation = s.Operation
		},
	} {
		foreign, owner := s, registration
		change(&foreign, &owner)
		if _, err := actionPrimaryFactorSubjects(foreign, owner, 7, 7); err == nil {
			t.Fatal("deletion action broadened factor scope")
		}
	}
}
