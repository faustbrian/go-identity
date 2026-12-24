package identity_test

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestOrganizationDeletionCloseIsARecordOperationOfAServiceAccount(t *testing.T) {
	operation := identity.OrganizationDeletionCloseOperation()
	if operation.Validate() != nil {
		t.Fatal("organization deletion closure is not a valid record operation")
	}
	binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", RecordID: "org-a",
		ActorID: "reconciler", ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID,
		SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, PolicyID: "organization-policy", PolicyVersion: 1,
		CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: operation,
		Fields: []identity.FeatureField{{Name: "version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}}}}
	if _, err := identity.NewFeatureCommand(spec); err != nil {
		t.Fatal("selected organization deletion closure was rejected", err)
	}
	for name, change := range map[string]func(*identity.FeatureOperation){
		"user subject alias":      func(o *identity.FeatureOperation) { o.SubjectRequirement = identity.FeatureSubjectUser },
		"anonymous subject alias": func(o *identity.FeatureOperation) { o.SubjectRequirement = identity.FeatureSubjectAnonymousFlow },
		"foreign owner":           func(o *identity.FeatureOperation) { o.Owner = "scim" },
		"schema reused": func(o *identity.FeatureOperation) {
			o.OperationID, o.SubjectRequirement = "organization.deletion.reopen", identity.FeatureSubjectUser
		},
		"other schema version": func(o *identity.FeatureOperation) { o.SchemaVersion = 2 },
	} {
		candidate := operation
		change(&candidate)
		if candidate.Validate() == nil {
			t.Fatal(name, "claimed the organization deletion closure")
		}
	}
}
