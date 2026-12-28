package identity

import "testing"

func TestSSODirectoryGenerationCloseOrganizationDeletionOperationIsAnExactNativeRecordOperation(t *testing.T) {
	op := SSODirectoryGenerationCloseOrganizationDeletionOperation()
	if err := op.Validate(); err != nil {
		t.Fatal("the organization deletion generation close was refused", err)
	}
	if op.ValidateRecordVersions(4, 5) != nil || op.ValidateRecordVersions(4, 4) == nil || op.ValidateRecordVersions(4, 6) == nil || op.ValidateRecordVersions(0, 1) == nil {
		t.Fatal("the close must advance an existing generation by exactly one version")
	}
	for _, changed := range []func(*FeatureOperation){
		func(d *FeatureOperation) { d.Owner = "scim" },
		func(d *FeatureOperation) { d.SchemaVersion = 2 },
		func(d *FeatureOperation) { d.VersionPolicy = FeatureVersionUnchanged },
		func(d *FeatureOperation) { d.SubjectRequirement = FeatureSubjectUser },
		func(d *FeatureOperation) { d.OperationID = "identity.sso.directory-sync-cancel" },
		func(d *FeatureOperation) { d.SchemaID = "sso-directory-sync-cancel-v1" },
	} {
		d := op
		changed(&d)
		if d.Validate() == nil {
			t.Fatal("a descriptor differing from the native close was accepted", d)
		}
	}
}
