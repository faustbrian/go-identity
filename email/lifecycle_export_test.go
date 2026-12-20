package email

import (
	"crypto/sha256"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func emailExportCommandFixture(t *testing.T) LifecycleCheckpointCommand {
	t.Helper()
	key, _ := identity.NewPrivacyExportEvidenceKey(1, [32]byte{1})
	spec := identity.PrivacyExportSnapshotSpecV1{ExportID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AQEBAQEBAQEBAQEBAQEBAQ", SubjectID: "AgICAgICAgICAgICAgICAg", CommandID: "AwMDAwMDAwMDAwMDAwMDAw", IdentityVersion: 3, PrivacyEpoch: 4, LifecycleSequence: 5, RequestedAtMicroseconds: 1}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		spec.Cuts = append(spec.Cuts, identity.PrivacyExportContributorCutV1{ContributorID: owner, ProjectionID: identity.PrivacyExportStagedSubjectV1, CheckpointPosition: 7})
	}
	snapshot, err := key.SealSnapshotV1(spec)
	if err != nil {
		t.Fatal(err)
	}
	return LifecycleCheckpointCommand{Operation: LifecycleCheckpointExport, TenantID: spec.TenantID, SubjectID: spec.SubjectID, CommandID: spec.CommandID, ExpectedVersion: spec.IdentityVersion, PrivacyEpoch: spec.PrivacyEpoch, PolicyVersion: 9, ContributorVersion: 1, ExportSnapshot: snapshot}
}

func TestEmailLifecycleExportCommandAndResultBindOriginalSnapshot(t *testing.T) {
	c := emailExportCommandFixture(t)
	if err := c.Validate(); err != nil {
		t.Fatal("original export scope rejected", err)
	}
	snapshot := c.ExportSnapshot.Record()
	cut, _ := c.ExportSnapshot.Contributor("identity/email")
	f := identity.PrivacyExportFragmentV1{ExportID: snapshot.ExportID, TenantID: snapshot.TenantID, SubjectID: snapshot.SubjectID, CommandID: snapshot.CommandID, PrivacyEpoch: snapshot.PrivacyEpoch, EvidenceKeyVersion: snapshot.EvidenceKeyVersion, SnapshotDigest: snapshot.Digest, ContributorID: cut.ContributorID, ContractMajor: cut.ContractMajor, ContractMinor: cut.ContractMinor, ProjectionID: cut.ProjectionID, ScopeKeyDigest: cut.ScopeKeyDigest, RequestedCheckpoint: cut.Checkpoint, ObservedCheckpoint: cut.Checkpoint, SchemaMajor: 1, Classification: identity.PrivacyExportFragmentData, ContentLength: 3, ContentDigest: sha256.Sum256([]byte("[]\n"))}
	r := LifecycleCheckpointResult{Command: c, Outcome: LifecycleCheckpointApplied, ContentDigest: f.ContentDigest, Fragment: f}
	if err := r.ValidateExportFor(c); err != nil {
		t.Fatal("exact native staged fragment rejected", err)
	}
	for _, edit := range []func(*LifecycleCheckpointCommand){
		func(c *LifecycleCheckpointCommand) { c.TenantID = "other" },
		func(c *LifecycleCheckpointCommand) { c.SubjectID = "other" },
		func(c *LifecycleCheckpointCommand) { c.CommandID = "AgICAgICAgICAgICAgICAg" },
		func(c *LifecycleCheckpointCommand) { c.ExpectedVersion++ },
		func(c *LifecycleCheckpointCommand) { c.PrivacyEpoch++ },
		func(c *LifecycleCheckpointCommand) { c.Generation = 1 },
		func(c *LifecycleCheckpointCommand) { c.SnapshotID = "AQEBAQEBAQEBAQEBAQEBAQ" },
		func(c *LifecycleCheckpointCommand) { c.ContributorVersion++ },
		func(c *LifecycleCheckpointCommand) { c.ExportSnapshot = identity.PrivacyExportSnapshotV1{} },
	} {
		changed := c
		edit(&changed)
		if changed.Validate() == nil {
			t.Fatal("mixed or changed original scope admitted")
		}
	}
	for _, edit := range []func(*LifecycleCheckpointResult){
		func(r *LifecycleCheckpointResult) { r.Command.PolicyVersion++ },
		func(r *LifecycleCheckpointResult) { r.Fragment.CommandID = "AgICAgICAgICAgICAgICAg" },
		func(r *LifecycleCheckpointResult) { r.Fragment.SnapshotDigest[0] ^= 1 },
		func(r *LifecycleCheckpointResult) { r.Fragment.ScopeKeyDigest[0] ^= 1 },
		func(r *LifecycleCheckpointResult) { r.Fragment.ObservedCheckpoint.Position++ },
		func(r *LifecycleCheckpointResult) { r.Fragment.ContractMinor++ },
		func(r *LifecycleCheckpointResult) { r.Fragment.ContentDigest[0] ^= 1 },
		func(r *LifecycleCheckpointResult) { r.Outcome = LifecycleCheckpointOutcomeUnknown },
		func(r *LifecycleCheckpointResult) { r.RetiredCount = 1 },
		func(r *LifecycleCheckpointResult) { r.Held = true },
	} {
		changed := r
		edit(&changed)
		if changed.ValidateExportFor(c) == nil {
			t.Fatal("substituted fragment or erasure completion admitted")
		}
	}
	r.Outcome, r.Fragment.Classification, r.Fragment.ContentLength = LifecycleCheckpointNotApplicable, identity.PrivacyExportFragmentNotApplicable, 0
	r.Fragment.ContentDigest = sha256.Sum256(nil)
	r.ContentDigest = r.Fragment.ContentDigest
	if err := r.ValidateExportFor(c); err != nil {
		t.Fatal("exact native absence classification rejected", err)
	}
}

func TestEmailLifecycleExportDoesNotChangeErasureShapeOrSerialization(t *testing.T) {
	c := LifecycleCheckpointCommand{Operation: LifecycleCheckpointDelete, TenantID: "tenant", SubjectID: "subject", SnapshotID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ExpectedVersion: 2, PrivacyEpoch: 2, PolicyVersion: 1, ContributorVersion: 1}
	if c.Validate() != nil {
		t.Fatal("legacy deletion shape changed")
	}
	wire, err := json.Marshal(c)
	if err != nil || string(wire) != `{"Operation":"delete","TenantID":"tenant","SubjectID":"subject","SnapshotID":"AQEBAQEBAQEBAQEBAQEBAQ","Generation":1,"CommandID":"AgICAgICAgICAgICAgICAg","ExpectedVersion":2,"PrivacyEpoch":2,"PolicyVersion":1,"ContributorVersion":1}` {
		t.Fatal("default erasure serialization changed", err)
	}
	c.ExportSnapshot = emailExportCommandFixture(t).ExportSnapshot
	if c.Validate() == nil {
		t.Fatal("export snapshot became erasure authority")
	}
}
