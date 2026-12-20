package email

import (
	"crypto/sha256"

	identity "github.com/faustbrian/go-identity"
)

// LifecycleCheckpointExport dispatches one original staged email projection.
// ExportSnapshot binds the sealed scope/cut. PolicyVersion is the original
// privacy request's policy version, not erasure retention policy. The adapter
// must compare it to live owning Work; a valid snapshot alone is not authority.
// SnapshotID and Generation are zero: exports are not erasure cascades.
const LifecycleCheckpointExport LifecycleCheckpointOperation = "export"

func (c LifecycleCheckpointCommand) validateExport() error {
	invalid := InvalidLifecycleCheckpointError{}
	if !c.ExportSnapshot.Valid() || c.SnapshotID != "" || c.Generation != 0 || c.PolicyVersion == 0 || c.ContributorVersion != 1 {
		return invalid
	}
	snapshot := c.ExportSnapshot.Record()
	if c.TenantID != snapshot.TenantID || c.SubjectID != snapshot.SubjectID || c.CommandID != snapshot.CommandID || c.ExpectedVersion != snapshot.IdentityVersion || c.PrivacyEpoch != snapshot.PrivacyEpoch {
		return invalid
	}
	cut, selected := c.ExportSnapshot.Contributor("identity/email")
	if !selected || cut.ContractMajor != 1 || cut.ContractMinor != 0 || cut.ProjectionID != identity.PrivacyExportStagedSubjectV1 || cut.Checkpoint.Major != 1 || cut.Checkpoint.Minor != 0 || cut.Checkpoint.Position == 0 {
		return invalid
	}
	return nil
}

// ValidateExportFor checks the exact typed staged result, not commit or
// publication. The actual native callback must still authenticate live Work
// and stage canonical bytes in its original transaction. Existing erasure
// contributors retain their separate acknowledgement/retirement authority.
func (r LifecycleCheckpointResult) ValidateExportFor(c LifecycleCheckpointCommand) error {
	invalid := InvalidLifecycleCheckpointError{}
	if c.Operation != LifecycleCheckpointExport || c.Validate() != nil || r.Command.Validate() != nil {
		return invalid
	}
	expected, actual := c, r.Command
	expected.ExportSnapshot, actual.ExportSnapshot = identity.PrivacyExportSnapshotV1{}, identity.PrivacyExportSnapshotV1{}
	if expected != actual || c.ExportSnapshot.Record().Digest != r.Command.ExportSnapshot.Record().Digest || r.RetiredCount != 0 || r.Held || r.Acknowledgement.Valid() {
		return invalid
	}
	snapshot := c.ExportSnapshot.Record()
	cut, _ := c.ExportSnapshot.Contributor("identity/email")
	f := r.Fragment
	sameScope := f.ExportID == snapshot.ExportID && f.TenantID == snapshot.TenantID && f.SubjectID == snapshot.SubjectID && f.CommandID == snapshot.CommandID && f.PrivacyEpoch == snapshot.PrivacyEpoch
	sameEvidence := f.EvidenceKeyVersion == snapshot.EvidenceKeyVersion && f.SnapshotDigest == snapshot.Digest && f.ScopeKeyDigest == cut.ScopeKeyDigest
	sameContract := f.ContributorID == cut.ContributorID && f.ContractMajor == cut.ContractMajor && f.ContractMinor == cut.ContractMinor && f.ProjectionID == cut.ProjectionID && f.SchemaMajor == 1 && f.SchemaMinor == 0
	sameCut := f.RequestedCheckpoint == cut.Checkpoint && f.ObservedCheckpoint == cut.Checkpoint
	if !sameScope || !sameEvidence || !sameContract || !sameCut || r.ContentDigest != f.ContentDigest {
		return invalid
	}
	if f.Classification == identity.PrivacyExportFragmentData && r.Outcome == LifecycleCheckpointApplied && f.ContentLength > 0 && f.ContentDigest != ([32]byte{}) {
		return nil
	}
	if f.Classification == identity.PrivacyExportFragmentNotApplicable && r.Outcome == LifecycleCheckpointNotApplicable && f.ContentLength == 0 && f.ContentDigest == sha256.Sum256(nil) {
		return nil
	}
	return invalid
}
