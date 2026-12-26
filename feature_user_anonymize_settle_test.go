package identity_test

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeSettleIsARecordOperationOfAServiceAccount(t *testing.T) {
	operation := identity.UserAnonymizeSettleOperation()
	if operation.Validate() != nil {
		t.Fatal("user anonymization settlement is not a valid record operation")
	}
	binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", RecordID: "user-a",
		ActorID: "reconciler", ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID,
		SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, PolicyID: "identity-policy", PolicyVersion: 1,
		CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: operation,
		Fields: []identity.FeatureField{{Name: "version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}}}}
	if _, err := identity.NewFeatureCommand(spec); err != nil {
		t.Fatal("selected user anonymization settlement was rejected", err)
	}
	for name, change := range map[string]func(*identity.FeatureOperation){
		"user subject alias":      func(o *identity.FeatureOperation) { o.SubjectRequirement = identity.FeatureSubjectUser },
		"anonymous subject alias": func(o *identity.FeatureOperation) { o.SubjectRequirement = identity.FeatureSubjectAnonymousFlow },
		"foreign owner":           func(o *identity.FeatureOperation) { o.Owner = "identity/session" },
		"schema reused": func(o *identity.FeatureOperation) {
			o.OperationID, o.SubjectRequirement = "identity.user.anonymize-reopen", identity.FeatureSubjectUser
		},
		"other schema version": func(o *identity.FeatureOperation) { o.SchemaVersion = 2 },
	} {
		candidate := operation
		change(&candidate)
		if candidate.Validate() == nil {
			t.Fatal(name, "claimed the user anonymization settlement")
		}
	}
}
