package i18n

import (
	"crypto/sha256"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func lifecycleSnapshot(t *testing.T, projection identity.PrivacyExportProjectionV1) identity.PrivacyExportSnapshotV1 {
	t.Helper()
	key, _ := identity.NewPrivacyExportEvidenceKey(1, [32]byte{1})
	spec := identity.PrivacyExportSnapshotSpecV1{ExportID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AQEBAQEBAQEBAQEBAQEBAQ", SubjectID: "AgICAgICAgICAgICAgICAg", CommandID: "AwMDAwMDAwMDAwMDAwMDAw", IdentityVersion: 1, PrivacyEpoch: 1, LifecycleSequence: 1, RequestedAtMicroseconds: 1}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		p := identity.PrivacyExportSubjectJournalV1
		if owner == "identity/i18n" {
			p = projection
		}
		spec.Cuts = append(spec.Cuts, identity.PrivacyExportContributorCutV1{ContributorID: owner, ProjectionID: p, CheckpointPosition: 1})
	}
	snapshot, err := key.SealSnapshotV1(spec)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

// An export is admitted only for the subject-journal projection of this
// contributor; a data fragment is accepted only when applied with content,
// and a held export result is refused.
func TestPreferenceLifecycleExportProjectionAndDataFragment(t *testing.T) {
	staged := PreferenceLifecycleCommand{Operation: PreferenceLifecycleExport, Snapshot: lifecycleSnapshot(t, identity.PrivacyExportStagedSubjectV1)}
	if staged.Validate() == nil {
		t.Fatal("export admitted a staged projection for identity/i18n")
	}
	c := PreferenceLifecycleCommand{Operation: PreferenceLifecycleExport, Snapshot: lifecycleSnapshot(t, identity.PrivacyExportSubjectJournalV1)}
	scope := c.Snapshot.Record()
	cut, _ := c.Snapshot.Contributor("identity/i18n")
	f := identity.PrivacyExportFragmentV1{ExportID: scope.ExportID, TenantID: scope.TenantID, SubjectID: scope.SubjectID, CommandID: scope.CommandID, PrivacyEpoch: scope.PrivacyEpoch, EvidenceKeyVersion: scope.EvidenceKeyVersion, SnapshotDigest: scope.Digest, ContributorID: cut.ContributorID, ContractMajor: cut.ContractMajor, ContractMinor: cut.ContractMinor, ProjectionID: cut.ProjectionID, ScopeKeyDigest: cut.ScopeKeyDigest, RequestedCheckpoint: cut.Checkpoint, ObservedCheckpoint: cut.Checkpoint, SchemaMajor: 1, Classification: identity.PrivacyExportFragmentData, ContentLength: 12, ContentDigest: sha256.Sum256([]byte("preference"))}
	data := PreferenceLifecycleResult{Command: c, State: PreferenceLifecycleApplied, Fragment: f}
	if err := data.ValidateFor(c); err != nil {
		t.Fatal("exact data fragment refused", err)
	}
	held := data
	held.Held = true
	if held.ValidateFor(c) == nil {
		t.Fatal("held export result accepted")
	}
	invalid := c
	invalid.Snapshot = identity.PrivacyExportSnapshotV1{}
	if data.ValidateFor(invalid) == nil {
		t.Fatal("result validated against an invalid command")
	}
}

// Erasure results carry no fragment; pending may be held but unknown may not;
// a not-applicable acknowledgement needs an absent expected version; any
// other state is refused.
func TestPreferenceLifecycleErasureResultStates(t *testing.T) {
	c := PreferenceLifecycleCommand{Operation: PreferenceLifecycleDelete, Key: PreferenceKey{TenantID: "tenant", SubjectID: "subject"}, CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ManifestVersion: "identity-lifecycle-consumers-v1", PrivacyEpoch: 2, ExpectedVersion: 3, Limit: 1}
	badCascade := c
	badCascade.CascadeID = "not-a-cascade"
	if badCascade.Validate() == nil {
		t.Fatal("malformed cascade identity accepted")
	}
	pending := PreferenceLifecycleResult{Command: c, State: PreferenceLifecyclePending, Held: true}
	if err := pending.ValidateFor(c); err != nil {
		t.Fatal("held pending result refused", err)
	}
	unknown := PreferenceLifecycleResult{Command: c, State: PreferenceLifecycleOutcomeUnknown}
	if err := unknown.ValidateFor(c); err != nil {
		t.Fatal("unknown result refused", err)
	}
	unknown.Held = true
	if unknown.ValidateFor(c) == nil {
		t.Fatal("held outcome-unknown result accepted")
	}
	withFragment := pending
	withFragment.Fragment.ContentLength = 1
	if withFragment.ValidateFor(c) == nil {
		t.Fatal("erasure result carried an export fragment")
	}
	key, _ := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{1})
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: c.CascadeID, Generation: 1, ConsumerID: "identity/i18n", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: strings.Repeat("a", 64), EventSchemaMajor: 1, CheckpointVersion: 4, MutationVersion: 4, Status: identity.LifecycleAcknowledgementNotApplicable, OccurredAtMicroseconds: 1}, key)
	if err != nil {
		t.Fatal(err)
	}
	absent := PreferenceLifecycleResult{Command: c, State: PreferenceLifecycleNotApplicable, Acknowledgement: ack}
	if absent.ValidateFor(c) == nil {
		t.Fatal("not-applicable acknowledgement accepted for an existing preference version")
	}
	zero := c
	zero.ExpectedVersion = 0
	absent.Command = zero
	if err := absent.ValidateFor(zero); err != nil {
		t.Fatal("not-applicable acknowledgement refused for an absent preference", err)
	}
	other := PreferenceLifecycleResult{Command: c, State: "skipped"}
	if other.ValidateFor(c) == nil {
		t.Fatal("unknown lifecycle state accepted")
	}
}
