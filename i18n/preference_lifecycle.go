package i18n

import (
	"context"
	"crypto/sha256"
	"fmt"

	identity "github.com/faustbrian/go-identity"
)

// PreferenceLifecycleOperation selects one existing personal-data owner.
type PreferenceLifecycleOperation string

const (
	PreferenceLifecycleExport    PreferenceLifecycleOperation = "export"
	PreferenceLifecycleAnonymize PreferenceLifecycleOperation = "anonymize"
	PreferenceLifecycleDelete    PreferenceLifecycleOperation = "delete"
)

// PreferenceLifecycleCommand selects an exact original cut, never authority.
// Export uses only Snapshot: its authenticated binding supplies tenant, subject,
// command, version, epoch and checkpoint; the stored cut supplies canonical
// locale and consent/notice. The native worker must also hold original live Work.
//
// Erase-all uses Key, CommandID, CascadeID, ManifestVersion, Generation,
// PrivacyEpoch and ExpectedVersion (the original durable preference version,
// zero only for proved absence). Limit is 1..1024 retained payloads per call.
// Locale and notice are deliberately not erase inputs: retaining them for
// historical retries would retain the personal data the operation must erase.
// The native owner must compare these fields under its existing admission lock
// and bind ExpectedVersion to its durable original cut, including on retries.
// Snapshot must be zero for erasure; the other fields must be zero for export.
type PreferenceLifecycleCommand struct {
	Operation       PreferenceLifecycleOperation
	Snapshot        identity.PrivacyExportSnapshotV1
	Key             PreferenceKey
	CommandID       identity.CommandID
	CascadeID       identity.CascadeID
	ManifestVersion string
	Generation      uint64
	PrivacyEpoch    uint64
	ExpectedVersion uint64
	Limit           int
}

// Validate checks the closed shape, not worker authority, current eligibility,
// a database cut or a completed result. It performs no IO.
func (c PreferenceLifecycleCommand) Validate() error {
	invalid := PreferenceInputError{}
	if c.Operation == PreferenceLifecycleExport {
		if !c.Snapshot.Valid() || c.Key != (PreferenceKey{}) || c.CommandID != "" || c.CascadeID != "" || c.ManifestVersion != "" || c.Generation != 0 || c.PrivacyEpoch != 0 || c.ExpectedVersion != 0 || c.Limit != 0 {
			return invalid
		}
		binding, ok := c.Snapshot.Contributor("identity/i18n")
		if !ok || binding.ContractMajor != 1 || binding.ContractMinor != 0 || binding.ProjectionID != identity.PrivacyExportSubjectJournalV1 || binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 {
			return invalid
		}
		return nil
	}
	if c.Operation != PreferenceLifecycleAnonymize && c.Operation != PreferenceLifecycleDelete {
		return invalid
	}
	if c.Snapshot.Valid() || !validPreferenceKey(c.Key) || c.ManifestVersion != "identity-lifecycle-consumers-v1" || c.Generation == 0 || c.PrivacyEpoch == 0 || c.Limit < 1 || c.Limit > 1024 {
		return invalid
	}
	if _, err := identity.ParseCommandID(string(c.CommandID)); err != nil {
		return invalid
	}
	if _, err := identity.ParseCascadeID(string(c.CascadeID)); err != nil {
		return invalid
	}
	return nil
}

// PreferenceLifecycleState is this contributor's result, not account closure.
type PreferenceLifecycleState string

const (
	PreferenceLifecycleApplied        PreferenceLifecycleState = "applied"
	PreferenceLifecycleNotApplicable  PreferenceLifecycleState = "not-applicable"
	PreferenceLifecyclePending        PreferenceLifecycleState = "pending"
	PreferenceLifecycleOutcomeUnknown PreferenceLifecycleState = "outcome-unknown"
)

// PreferenceLifecycleResult binds output to its complete submitted command.
// Export returns the canonical fragment after staging through borrowed Work;
// the native worker still owns commit/publication. Erasure returns its original
// authenticated acknowledgement only after a known commit. Pending and unknown
// results carry no completion evidence. Held is meaningful only for pending.
type PreferenceLifecycleResult struct {
	Command         PreferenceLifecycleCommand
	State           PreferenceLifecycleState
	Held            bool
	Fragment        identity.PrivacyExportFragmentV1
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// PreferenceLifecycleContributor is the storage-neutral consumer-owned port.
// Implementations must bound IO by context, authenticate original owner scope,
// reject stale/altered cuts before effects, and reconcile unknown commits with
// the same command. An export snapshot or scalar cascade identifier alone is
// not authority. No implementation may replace the actual three native owners
// with a new journal, infer absence or acknowledge partial/unknown work.
type PreferenceLifecycleContributor interface {
	ContributePreferenceLifecycle(context.Context, PreferenceLifecycleCommand) (PreferenceLifecycleResult, error)
}

// ValidateFor rejects mixed output and any changed command binding. This is
// structural checking of already authenticated output, not admission, commit,
// publication or an independent verification of staged export bytes.
func (r PreferenceLifecycleResult) ValidateFor(c PreferenceLifecycleCommand) error {
	invalid := PreferenceUnavailableError{}
	if c.Validate() != nil || r.Command.Validate() != nil {
		return invalid
	}
	expected, observed := c, r.Command
	expected.Snapshot, observed.Snapshot = identity.PrivacyExportSnapshotV1{}, identity.PrivacyExportSnapshotV1{}
	if expected != observed || c.Snapshot.Record().Digest != r.Command.Snapshot.Record().Digest {
		return invalid
	}
	if c.Operation == PreferenceLifecycleExport {
		if r.Acknowledgement.Valid() || r.Held {
			return invalid
		}
		snapshot := c.Snapshot.Record()
		cut, _ := c.Snapshot.Contributor("identity/i18n")
		f := r.Fragment
		sameOriginalScope := f.ExportID == snapshot.ExportID && f.TenantID == snapshot.TenantID && f.SubjectID == snapshot.SubjectID && f.CommandID == snapshot.CommandID && f.PrivacyEpoch == snapshot.PrivacyEpoch
		sameEvidence := f.EvidenceKeyVersion == snapshot.EvidenceKeyVersion && f.SnapshotDigest == snapshot.Digest && f.ScopeKeyDigest == cut.ScopeKeyDigest
		sameContract := f.ContributorID == cut.ContributorID && f.ContractMajor == cut.ContractMajor && f.ContractMinor == cut.ContractMinor && f.ProjectionID == cut.ProjectionID && f.SchemaMajor == 1 && f.SchemaMinor == 0
		sameCut := f.RequestedCheckpoint == cut.Checkpoint && f.ObservedCheckpoint == cut.Checkpoint
		if !sameOriginalScope || !sameEvidence || !sameContract || !sameCut {
			return invalid
		}
		if f.Classification == identity.PrivacyExportFragmentData && r.State == PreferenceLifecycleApplied && f.ContentLength > 0 && f.ContentDigest != ([32]byte{}) {
			return nil
		}
		if f.Classification == identity.PrivacyExportFragmentNotApplicable && r.State == PreferenceLifecycleNotApplicable && f.ContentLength == 0 && f.ContentDigest == sha256.Sum256(nil) {
			return nil
		}
		return invalid
	}
	if r.Fragment != (identity.PrivacyExportFragmentV1{}) {
		return invalid
	}
	switch r.State {
	case PreferenceLifecyclePending, PreferenceLifecycleOutcomeUnknown:
		if r.Acknowledgement.Valid() || r.Held && r.State != PreferenceLifecyclePending {
			return invalid
		}
		return nil
	case PreferenceLifecycleApplied, PreferenceLifecycleNotApplicable:
		if !r.Acknowledgement.Valid() || r.Held {
			return invalid
		}
		a := r.Acknowledgement.Record()
		if a.CascadeID != c.CascadeID || a.Generation != c.Generation || a.ConsumerID != "identity/i18n" || string(a.Status) != string(r.State) {
			return invalid
		}
		if (c.ExpectedVersion == 0) != (r.State == PreferenceLifecycleNotApplicable) {
			return invalid
		}
		return nil
	default:
		return invalid
	}
}

func (PreferenceLifecycleCommand) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("i18n.PreferenceLifecycleCommand(redacted)"))
}
func (PreferenceLifecycleResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("i18n.PreferenceLifecycleResult(redacted)"))
}
