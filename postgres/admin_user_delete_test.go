package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestAdminUserDeleteOperationIsAValidFeature(t *testing.T) {
	if err := adminUserDeleteOperation().Validate(); err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "target", ActorID: "operator", ActorKind: "user", OperationID: adminUserDeleteAction, PolicyID: "identity-admin", PolicyVersion: 1, SchemaID: adminUserDeleteOperation().SchemaID, SchemaVersion: 1, CorrelationID: string(id), RecordID: "target"}
	if _, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: adminUserDeleteOperation(), Fields: []identity.FeatureField{{Name: "admin.user-delete.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "abuse"}}}}); err != nil {
		t.Fatal(err)
	}
}
