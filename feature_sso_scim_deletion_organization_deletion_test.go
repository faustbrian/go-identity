package identity

import "testing"

func TestSSOSCIMDeletionOrganizationDeletionOperationIsAnExactNativeRecordOperation(t *testing.T) {
	op := SSOSCIMDeletionOrganizationDeletionOperation()
	if err := op.Validate(); err != nil {
		t.Fatal("the SSO organization deletion acknowledgement was refused", err)
	}
	if op.ValidateRecordVersions(4, 4) != nil || op.ValidateRecordVersions(4, 5) == nil || op.ValidateRecordVersions(0, 0) == nil {
		t.Fatal("the acknowledgement must record the connection at its unchanged positive version")
	}
	for _, changed := range []func(*FeatureOperation){
		func(d *FeatureOperation) { d.Owner = "scim" },
		func(d *FeatureOperation) { d.SchemaVersion = 2 },
		func(d *FeatureOperation) { d.VersionPolicy = FeatureVersionSequential },
		func(d *FeatureOperation) { d.SchemaID = "sso-directory-sync-scim-deletion-ack-v1" },
		func(d *FeatureOperation) { d.OperationID = "identity.sso.directory-sync-scim-deletion-acknowledge" },
		func(d *FeatureOperation) { d.SubjectRequirement = FeatureSubjectUser },
	} {
		d := op
		changed(&d)
		if d.Validate() == nil {
			t.Fatal("a descriptor differing from the native acknowledgement was accepted", d)
		}
	}
	// The administrator's acknowledgement keeps its user subject.
	admin := FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion-acknowledge",
		SchemaID: "sso-directory-sync-scim-deletion-ack-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired}
	if admin.Validate() != nil {
		t.Fatal("the administrator's acknowledgement was refused")
	}
}
