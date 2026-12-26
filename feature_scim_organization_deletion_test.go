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
		if advances != (op.VersionPolicy == FeatureVersionSequential) || !advances && op.VersionPolicy != FeatureVersionUnchanged {
			t.Fatal("only admission and settlement advance the connection version", op.OperationID, op.VersionPolicy)
		}
		// A record operation targets an existing connection.
		if op.ValidateRecordVersions(0, 1) == nil {
			t.Fatal("a SCIM organization deletion step created its record", op.OperationID)
		}
		if advanced := op.ValidateRecordVersions(4, 5) == nil; advanced != advances {
			t.Fatal("a SCIM organization deletion step decided advancing the connection wrongly", op.OperationID, advanced)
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
				o.VersionPolicy = FeatureVersionSequential + FeatureVersionUnchanged - o.VersionPolicy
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

func TestFeatureVersionUnchangedAdmitsOnlyAnUnchangedRecord(t *testing.T) {
	op := FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.organization-deletion.scim-ack", SchemaID: "scim-connection-delete-organization-deletion-scim-ack-v1",
		SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord, VersionPolicy: FeatureVersionUnchanged}
	for _, c := range []struct {
		before, after uint64
		valid         bool
	}{{4, 4, true}, {^uint64(0), ^uint64(0), true}, {4, 5, false}, {0, 0, false}, {0, 1, false}, {5, 4, false}} {
		if (op.ValidateRecordVersions(c.before, c.after) == nil) != c.valid {
			t.Fatal("an unchanged-version transition was decided wrongly", c)
		}
	}
	omitted := FeatureOperation{Owner: "scim", OperationID: "identity.scim.other", SchemaID: "scim-other-v1", SchemaVersion: 1, VersionPolicy: FeatureVersionUnchanged}
	if omitted.Validate() == nil {
		t.Fatal("a record-free operation selected the unchanged policy")
	}
	beyond := op
	beyond.VersionPolicy = FeatureVersionUnchanged + 1
	if beyond.Validate() == nil {
		t.Fatal("an unknown version policy was accepted")
	}
	// The returned list is a copy.
	ops := SCIMConnectionOrganizationDeletionOperations()
	ops[0].SchemaVersion = 9
	if SCIMConnectionOrganizationDeletionOperations()[0].SchemaVersion != 1 {
		t.Fatal("a caller changed the native SCIM organization deletion list")
	}
}
