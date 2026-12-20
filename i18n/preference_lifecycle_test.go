package i18n

import (
	"crypto/sha256"
	identity "github.com/faustbrian/go-identity"
	"strings"
	"testing"
)

func TestPreferenceLifecycleExportUsesCompleteOriginalSnapshot(t *testing.T) {
	key, _ := identity.NewPrivacyExportEvidenceKey(1, [32]byte{1})
	spec := identity.PrivacyExportSnapshotSpecV1{ExportID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AQEBAQEBAQEBAQEBAQEBAQ", SubjectID: "AgICAgICAgICAgICAgICAg", CommandID: "AwMDAwMDAwMDAwMDAwMDAw", IdentityVersion: 1, PrivacyEpoch: 1, LifecycleSequence: 1, RequestedAtMicroseconds: 1}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		spec.Cuts = append(spec.Cuts, identity.PrivacyExportContributorCutV1{ContributorID: owner, ProjectionID: identity.PrivacyExportSubjectJournalV1, CheckpointPosition: 1})
	}
	snapshot, err := key.SealSnapshotV1(spec)
	if err != nil {
		t.Fatal(err)
	}
	c := PreferenceLifecycleCommand{Operation: PreferenceLifecycleExport, Snapshot: snapshot}
	if c.Validate() != nil {
		t.Fatal("complete authenticated original snapshot rejected")
	}
	scope := snapshot.Record()
	cut, _ := snapshot.Contributor("identity/i18n")
	f := identity.PrivacyExportFragmentV1{ExportID: scope.ExportID, TenantID: scope.TenantID, SubjectID: scope.SubjectID, CommandID: scope.CommandID, PrivacyEpoch: scope.PrivacyEpoch, EvidenceKeyVersion: scope.EvidenceKeyVersion, SnapshotDigest: scope.Digest, ContributorID: cut.ContributorID, ContractMajor: cut.ContractMajor, ContractMinor: cut.ContractMinor, ProjectionID: cut.ProjectionID, ScopeKeyDigest: cut.ScopeKeyDigest, RequestedCheckpoint: cut.Checkpoint, ObservedCheckpoint: cut.Checkpoint, SchemaMajor: 1, Classification: identity.PrivacyExportFragmentNotApplicable, ContentDigest: sha256.Sum256(nil)}
	result := PreferenceLifecycleResult{Command: c, State: PreferenceLifecycleNotApplicable, Fragment: f}
	if result.ValidateFor(c) != nil {
		t.Fatal("exact absent fragment rejected")
	}
	for _, edit := range []func(*PreferenceLifecycleResult){
		func(r *PreferenceLifecycleResult) { r.Fragment.ScopeKeyDigest[0] ^= 1 },
		func(r *PreferenceLifecycleResult) { r.Fragment.SnapshotDigest[0] ^= 1 },
		func(r *PreferenceLifecycleResult) { r.Fragment.ContractMinor++ },
		func(r *PreferenceLifecycleResult) { r.Fragment.RequestedCheckpoint.Position++ },
		func(r *PreferenceLifecycleResult) { r.Fragment.ObservedCheckpoint.Position++ },
		func(r *PreferenceLifecycleResult) { r.Fragment.ContentDigest = [32]byte{} },
		func(r *PreferenceLifecycleResult) { r.Fragment.ContentLength = 1 },
		func(r *PreferenceLifecycleResult) { r.State = PreferenceLifecycleApplied },
	} {
		changed := result
		edit(&changed)
		if changed.ValidateFor(c) == nil {
			t.Fatal("foreign cut or inferred absent fragment accepted")
		}
	}
	mixed := c
	mixed.Key = PreferenceKey{TenantID: "tenant", SubjectID: "subject"}
	if mixed.Validate() == nil {
		t.Fatal("export accepted competing caller scope")
	}
	mixed = c
	mixed.Operation = PreferenceLifecycleDelete
	if mixed.Validate() == nil {
		t.Fatal("export snapshot became erasure authority")
	}
}

func TestPreferenceLifecycleResultRejectsSubstitutedCommandOrCompletion(t *testing.T) {
	c := PreferenceLifecycleCommand{Operation: PreferenceLifecycleDelete, Key: PreferenceKey{TenantID: "tenant", SubjectID: "subject"}, CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ManifestVersion: "identity-lifecycle-consumers-v1", PrivacyEpoch: 2, ExpectedVersion: 3, Limit: 1}
	key, _ := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{1})
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: c.CascadeID, Generation: 1, ConsumerID: "identity/i18n", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: strings.Repeat("a", 64), EventSchemaMajor: 1, CheckpointVersion: 4, MutationVersion: 4, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: 1}, key)
	if err != nil {
		t.Fatal(err)
	}
	result := PreferenceLifecycleResult{Command: c, State: PreferenceLifecycleApplied, Acknowledgement: ack}
	if err := result.ValidateFor(c); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*PreferenceLifecycleResult){
		func(r *PreferenceLifecycleResult) { r.Command.Key.SubjectID = "other" },
		func(r *PreferenceLifecycleResult) { r.Command.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		func(r *PreferenceLifecycleResult) { r.Command.ExpectedVersion++ },
		func(r *PreferenceLifecycleResult) { r.Command.Generation++ },
		func(r *PreferenceLifecycleResult) { r.Command.Operation = PreferenceLifecycleAnonymize },
		func(r *PreferenceLifecycleResult) { r.Command.PrivacyEpoch++ },
		func(r *PreferenceLifecycleResult) { r.State = PreferenceLifecyclePending },
		func(r *PreferenceLifecycleResult) { r.State = PreferenceLifecycleOutcomeUnknown },
		func(r *PreferenceLifecycleResult) { r.State = PreferenceLifecycleNotApplicable },
		func(r *PreferenceLifecycleResult) { r.Acknowledgement = identity.LifecycleAcknowledgementV1{} },
	} {
		changed := result
		edit(&changed)
		if changed.ValidateFor(c) == nil {
			t.Fatal("substituted command or completion accepted")
		}
	}
}

func TestPreferenceLifecycleCommandRejectsMixedAndUnboundScope(t *testing.T) {
	command := PreferenceLifecycleCommand{Operation: PreferenceLifecycleDelete,
		Key:       PreferenceKey{TenantID: "tenant", SubjectID: "subject"},
		CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1,
		CommandID: "AgICAgICAgICAgICAgICAg", ManifestVersion: "identity-lifecycle-consumers-v1", PrivacyEpoch: 2, ExpectedVersion: 3, Limit: 1}
	if err := command.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*PreferenceLifecycleCommand){
		func(c *PreferenceLifecycleCommand) { c.Operation = "unselected" },
		func(c *PreferenceLifecycleCommand) { c.CommandID = "" },
		func(c *PreferenceLifecycleCommand) { c.ManifestVersion = "another" },
		func(c *PreferenceLifecycleCommand) { c.Generation = 0 },
		func(c *PreferenceLifecycleCommand) { c.PrivacyEpoch = 0 },
		func(c *PreferenceLifecycleCommand) { c.Limit = 1025 },
		func(c *PreferenceLifecycleCommand) { c.Key.SubjectID = "" },
	} {
		changed := command
		edit(&changed)
		if changed.Validate() == nil {
			t.Fatal("unbound lifecycle command accepted")
		}
	}
}
