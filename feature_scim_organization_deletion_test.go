package identity

import "testing"

func TestSCIMConnectionOrganizationDeletionOperationsAreExactNativeRecordOperations(t *testing.T) {
	ops := SCIMConnectionOrganizationDeletionOperations()
	if len(ops) != 15 {
		t.Fatal("the SCIM organization deletion steps changed", len(ops))
	}
	seen := map[string]bool{}
	for i, op := range ops {
		if err := op.Validate(); err != nil {
			t.Fatal("a listed SCIM organization deletion operation is refused", op.OperationID, err)
		}
		if op.Owner != "scim" || op.SubjectRequirement != FeatureSubjectRecord || op.RecordRequirement != FeatureRecordRequired || seen[op.OperationID] || seen[op.SchemaID] {
			t.Fatal("a SCIM organization deletion operation is not a distinct record operation", op)
		}
		seen[op.OperationID], seen[op.SchemaID] = true, true
		advances := i == 0 || i == len(ops)-1
		if advances != (op.VersionPolicy == FeatureVersionSequential) {
			t.Fatal("only admission and settlement advance the connection version", op.OperationID, op.VersionPolicy)
		}
		// A record operation targets an existing connection.
		if op.ValidateRecordVersions(0, 1) == nil {
			t.Fatal("a SCIM organization deletion step created its record", op.OperationID)
		}
		if op.ValidateRecordVersions(4, 5) != nil {
			t.Fatal("a SCIM organization deletion step refused advancing the connection", op.OperationID)
		}
		if unchanged := op.ValidateRecordVersions(4, 4) == nil; unchanged == advances {
			t.Fatal("an unchanged connection version was decided wrongly", op.OperationID, unchanged)
		}
		// Any field change makes the descriptor an unlisted claim.
		for name, mutate := range map[string]func(*FeatureOperation){
			"owner":   func(o *FeatureOperation) { o.Owner = "sso" },
			"schema":  func(o *FeatureOperation) { o.SchemaID += "x" },
			"version": func(o *FeatureOperation) { o.SchemaVersion = 2 },
			"policy": func(o *FeatureOperation) {
				o.VersionPolicy = FeatureVersionSequential + FeatureVersionSequentialOrUnchanged - o.VersionPolicy
			},
			"operation": func(o *FeatureOperation) { o.OperationID += "x" },
		} {
			changed := op
			mutate(&changed)
			if changed.Validate() == nil {
				t.Fatal("a changed SCIM organization deletion descriptor was accepted", op.OperationID, name)
			}
		}
	}
}

func TestUnlistedSCIMRecordOperationIsRefused(t *testing.T) {
	for _, op := range []FeatureOperation{
		{Owner: "scim", OperationID: "identity.scim.connection-delete.organization-deletion.extra", SchemaID: "scim-connection-delete-organization-deletion-extra-v1",
			SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord},
		{Owner: "scim", OperationID: "identity.scim.connection-delete.settle", SchemaID: "scim-connection-deletion-settlement-v1",
			SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord},
	} {
		if op.Validate() == nil {
			t.Fatal("an unlisted SCIM record operation was accepted", op.OperationID)
		}
	}
	// The human cascade keeps its user subject.
	human := FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.settle", SchemaID: "scim-connection-deletion-settlement-v1",
		SchemaVersion: 1, RecordRequirement: FeatureRecordRequired}
	if human.Validate() != nil {
		t.Fatal("the human settlement operation was refused")
	}
}
