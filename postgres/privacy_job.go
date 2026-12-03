package postgres

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// stagePrivacyExportSnapshot owns the private storage phase of the protected
// request. Its receipt remains provisional until the coordinator commits the
// original proof, audit and lifecycle effects; it grants no worker authority.
func stagePrivacyExportSnapshot(ctx context.Context, w Work, command identity.PrivacyExportRequestCommand, key identity.PrivacyExportEvidenceKey) (identity.PrivacyExportRequestReceipt, error) {
	return stagePrivacyExportSnapshotWithFragments(ctx, w, command, key, nil)
}

func stagePrivacyExportSnapshotWithFragments(ctx context.Context, w Work, command identity.PrivacyExportRequestCommand, key identity.PrivacyExportEvidenceKey, cipher *privacyExportFragmentCipher) (identity.PrivacyExportRequestReceipt, error) {
	zero := identity.PrivacyExportRequestReceipt{}
	if err := w.usable(); err != nil {
		return zero, err
	}
	if err := runPrivacyExportAdmission(ctx, w, command, false); err != nil {
		return zero, err
	}
	// The native session check freezes the signed projection selection. Use
	// that copy for every remaining phase, including terminal session recheck.
	command = w.state.privacyAdmission.command
	if _, err := allocatePrivacyExport(ctx, w, command); err != nil {
		return zero, err
	}
	return finishPrivacyExportSnapshot(ctx, w, key, cipher)
}

func finishPrivacyExportSnapshot(ctx context.Context, w Work, key identity.PrivacyExportEvidenceKey, cipher *privacyExportFragmentCipher) (identity.PrivacyExportRequestReceipt, error) {
	zero := identity.PrivacyExportRequestReceipt{}
	if err := w.usable(); err != nil {
		return zero, err
	}
	allocation, admission := w.state.privacyAllocation, w.state.privacyAdmission
	if allocation == nil || admission == nil || !admission.initialDone || admission.active || admission.finalDone {
		return zero, w.fail(w.state.ctx, invalidWork())
	}
	command := admission.command
	cuts, err := capturePrivacyExportCuts(ctx, w, command)
	if err != nil {
		return zero, err
	}
	snapshot, err := key.SealSnapshotV1(identity.PrivacyExportSnapshotSpecV1{
		ExportID: allocation.exportID, TenantID: command.Binding.TenantID,
		SubjectID: command.Binding.UserID, CommandID: command.Binding.CommandID,
		IdentityVersion: allocation.identityVersion, PrivacyEpoch: allocation.privacyEpoch,
		LifecycleSequence:       allocation.lifecycleSequence,
		RequestedAtMicroseconds: allocation.requestedAtMicroseconds,
		Cuts:                    cuts,
	})
	if err != nil {
		return zero, w.fail(w.state.ctx, identity.UnavailableError{})
	}
	if err := stagePrivacyExportFragments(ctx, w, snapshot, cipher); err != nil {
		return zero, err
	}
	receipt, err := persistPrivacyExportAllocation(ctx, w, command, snapshot, key)
	if err != nil {
		return zero, err
	}
	if err := runPrivacyExportAdmission(ctx, w, command, true); err != nil {
		return zero, err
	}
	return receipt, nil
}

// persistPrivacyExportAllocation stores immutable admission metadata in the
// same Work that allocated its epoch. No caller can enlist this private phase.
// The MAC verifies integrity, while the original Work independently verifies
// every captured position. The eventual protected owner must still enforce
// proof/policy and required audit/lifecycle effects before commit. Staging this
// row alone must never unlock a worker. No bearer or secret is stored here.
func persistPrivacyExportAllocation(ctx context.Context, w Work, c identity.PrivacyExportRequestCommand, snapshot identity.PrivacyExportSnapshotV1, key identity.PrivacyExportEvidenceKey) (identity.PrivacyExportRequestReceipt, error) {
	zero := identity.PrivacyExportRequestReceipt{}
	if err := w.usable(); err != nil {
		return zero, err
	}
	fail := func(err error) (identity.PrivacyExportRequestReceipt, error) { return zero, w.fail(w.state.ctx, err) }
	if ctx == nil || c.Binding != w.state.binding || w.state.privacyAllocation == nil || w.state.privacyReceipt != nil {
		return fail(invalidWork())
	}
	a := w.state.privacyAllocation
	digest, err := identity.PrivacyExportIntentDigest(c)
	if err != nil || digest != a.intentDigest || !snapshot.Valid() {
		return fail(invalidWork())
	}
	capture := a.cutCapture
	if !boundPrivacyCutCapture(w, a, capture) || capture.active || len(capture.cuts) == 0 || capture.admission.command.Proof.EnvelopeDigest() != c.Proof.EnvelopeDigest() {
		return fail(invalidWork())
	}
	record := snapshot.Record()
	if _, err := key.VerifySnapshotV1(record); err != nil {
		return fail(invalidWork())
	}
	if record.ExportID != a.exportID || record.TenantID != c.Binding.TenantID || record.SubjectID != c.Binding.UserID || record.CommandID != c.Binding.CommandID || record.IdentityVersion != a.identityVersion || record.PrivacyEpoch != a.privacyEpoch || record.LifecycleSequence != a.lifecycleSequence || record.RequestedAtMicroseconds != a.requestedAtMicroseconds {
		return fail(invalidWork())
	}
	if len(record.Contributors) != len(capture.cuts) {
		return fail(invalidWork())
	}
	for i, cut := range capture.cuts {
		binding := record.Contributors[i]
		if binding.ContributorID != cut.ContributorID || binding.ProjectionID != cut.ProjectionID || binding.Checkpoint.Position != cut.CheckpointPosition {
			return fail(invalidWork())
		}
		if binding.ProjectionID == identity.PrivacyExportStagedSubjectV1 && (!capture.fragmentsSealed || capture.fragmentSnapshot != record.Digest) {
			return fail(invalidWork())
		}
	}
	receipt := identity.PrivacyExportRequestReceipt{Status: identity.PrivacyExportQueued, Snapshot: record, ExpectedAuthorityVersion: c.ExpectedAuthorityVersion, ExpectedPrivacyEpoch: c.ExpectedPrivacyEpoch, MaximumBytes: c.MaximumBytes, ArtifactTTL: c.ArtifactTTL, IntentDigest: digest}
	// JSON is a bounded storage representation, not the integrity encoding:
	// the key owner verifies the unchanged deterministic-CBOR snapshot MAC.
	// Bytea avoids JSONB numeric coercion and preserves full uint64 counters.
	wire, err := json.Marshal(receipt)
	if err != nil || len(wire) == 0 || len(wire) > 32768 {
		return fail(identity.UnavailableError{})
	}
	changed, err := w.Exec(ctx, `INSERT INTO identity.privacy_export_jobs(tenant_id,user_id,export_id,command_id,privacy_epoch,status,requested_at,snapshot_digest,receipt)
 SELECT $1,$2,$3,$4,$5::text::numeric,'queued',$6,$7,$8
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2 AND status='active' AND privacy_disposition='idle'
 AND version::text=$9 AND authority_version::text=$10 AND privacy_epoch::text=$5`, string(record.TenantID), string(record.SubjectID), string(record.ExportID), string(record.CommandID), strconv.FormatUint(record.PrivacyEpoch, 10), time.UnixMicro(record.RequestedAtMicroseconds).UTC(), record.Digest[:], wire, strconv.FormatUint(a.identityVersion, 10), strconv.FormatUint(a.authorityVersion, 10))
	if err != nil {
		return fail(err)
	}
	if changed != 1 {
		return fail(identity.ConflictError{})
	}
	stored := receipt
	stored.Snapshot = snapshot.Record()
	w.state.privacyReceipt = &stored
	return receipt, nil
}
