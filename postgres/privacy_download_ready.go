package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type readyPrivacyDownloadArtifact struct {
	snapshot     identity.PrivacyExportSnapshotV1
	manifest     identity.PrivacyExportSealedManifestV1
	maximumBytes uint64
	generation   uint64
	publishedAt  time.Time
	checkedAt    time.Time
	object       PrivacyExportWorkerObjectID
	ciphertext   PrivacyExportWorkerCiphertextReceipt
}

// PrivacyDownloadArchive is an opaque primary observation for trusted staging.
// It is not proof or session authority and grants no right to serve bytes.
type PrivacyDownloadArchive struct{ artifact readyPrivacyDownloadArtifact }

func (PrivacyDownloadArchive) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("[REDACTED privacy download archive]"))
}

func (PrivacyDownloadArchive) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

// Manifest returns the authenticated, immutable archive manifest for this
// observation. Its metadata does not prove that the publication is still live.
func (a PrivacyDownloadArchive) Manifest() identity.PrivacyExportSealedManifestV1 {
	return a.artifact.manifest
}

// StorageBinding is for the trusted private object reader only. The reader
// must verify the exact ciphertext length/digest, and withhold the result
// until the native download transaction commits. Never put this in a reply.
func (a PrivacyDownloadArchive) StorageBinding() (PrivacyExportWorkerObjectID, PrivacyExportWorkerCiphertextReceipt, bool) {
	return a.artifact.object, a.artifact.ciphertext, a.artifact.manifest.Valid()
}

// PrivacyDownloadPlaintextBinding contains the original authenticated inputs
// for a trusted server decryptor. MaximumBytes is the original admission's
// aggregate byte ceiling, not a new caller limit. It contains no storage
// locator and grants no authority to read or serve bytes. Do not put it in a
// reply; the original observation must still pass native consumption checks.
type PrivacyDownloadPlaintextBinding struct {
	Snapshot     identity.PrivacyExportSnapshotV1
	Manifest     identity.PrivacyExportSealedManifestV1
	MaximumBytes uint64
}

func (PrivacyDownloadPlaintextBinding) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("[REDACTED privacy download plaintext binding]"))
}

func (PrivacyDownloadPlaintextBinding) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

// PlaintextBinding returns the captured snapshot, exact sealed manifest and
// original aggregate byte ceiling already authenticated by this observation.
// The zero observation and inconsistent metadata return false and no inputs.
// This does not reauthorize, renew or recheck current publication or session.
func (a PrivacyDownloadArchive) PlaintextBinding() (PrivacyDownloadPlaintextBinding, bool) {
	ready := a.artifact
	if !ready.snapshot.Valid() || !ready.manifest.Valid() || ready.maximumBytes == 0 || ready.maximumBytes > 1<<30 {
		return PrivacyDownloadPlaintextBinding{}, false
	}
	snapshot, manifest := ready.snapshot.Record(), ready.manifest.Record()
	if snapshot.Digest != manifest.SnapshotDigest || snapshot.ExportID != manifest.ExportID || snapshot.TenantID != manifest.TenantID ||
		snapshot.SubjectID != manifest.SubjectID || snapshot.PrivacyEpoch != manifest.PrivacyEpoch || snapshot.EvidenceKeyVersion != manifest.EvidenceKeyVersion ||
		manifest.ArchiveByteLength > ready.maximumBytes || ready.ciphertext.ByteLength <= manifest.ArchiveByteLength || ready.ciphertext.ByteLength > ready.maximumBytes {
		return PrivacyDownloadPlaintextBinding{}, false
	}
	return PrivacyDownloadPlaintextBinding{Snapshot: ready.snapshot, Manifest: ready.manifest, MaximumBytes: ready.maximumBytes}, true
}

// ObservePrivacyDownloadArchive authenticates the exact ready archive selected
// by the native owner's independently authorized tenant, user, job and version.
// The bounded primary transaction releases its locks before any storage I/O.
// No state is written. Only RequireObservedPrivacyDownload can recheck this
// observation within the separate command that actually spends the proof.
func ObservePrivacyDownloadArchive(ctx context.Context, pool *database.Pool, keys []identity.PrivacyExportEvidenceKey, key PrivacyExportWorkerJobKey, generation uint64) (PrivacyDownloadArchive, error) {
	if generation == 0 {
		return PrivacyDownloadArchive{}, identity.InvalidInputError{Field: "privacy_export_ready_artifact"}
	}
	return observePrivacyDownloadArchive(ctx, pool, keys, key, generation)
}

// ObserveCurrentPrivacyDownloadArchive is the selection boundary for a
// download request that names a job but does not choose a generation. It
// obtains the generation from the same locked, authenticated primary read;
// neither a browser nor presented proof may choose it. The caller must
// compare the proof to this exact generation and still spend it in Work.
func ObserveCurrentPrivacyDownloadArchive(ctx context.Context, pool *database.Pool, keys []identity.PrivacyExportEvidenceKey, key PrivacyExportWorkerJobKey) (PrivacyDownloadArchive, uint64, error) {
	archive, err := observePrivacyDownloadArchive(ctx, pool, keys, key, 0)
	return archive, archive.artifact.generation, err
}

func observePrivacyDownloadArchive(ctx context.Context, pool *database.Pool, keys []identity.PrivacyExportEvidenceKey, key PrivacyExportWorkerJobKey, generation uint64) (PrivacyDownloadArchive, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil {
		return PrivacyDownloadArchive{}, invalidPrivacyWorkerInput()
	}
	call, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	tx, err := pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return PrivacyDownloadArchive{}, readFailure(call, err)
	}
	defer func() {
		if tx != nil {
			_ = rollbackPreparation(tx)
		}
	}()
	ready, err := readReadyPrivacyDownloadArtifact(call, tx, keys, key, generation)
	rollbackErr := rollbackPreparation(tx)
	tx = nil
	if err != nil {
		return PrivacyDownloadArchive{}, err
	}
	if rollbackErr != nil || call.Err() != nil {
		return PrivacyDownloadArchive{}, readFailure(call, rollbackErr)
	}
	return PrivacyDownloadArchive{artifact: ready}, nil
}

// RequireReadyPrivacyDownload selects the unchanged publication stored on the
// primary. Only the exact native issuance participant may call it
// during its original admission, apply or final-commit callback. Selection and all locks
// belong to that callback's Work; this never opens a transaction, exposes the
// object key or renews the session. The caller must enforce current fresh
// session and policy, and verify all signed capability metadata separately.
func (w Work) RequireReadyPrivacyDownload(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, keys []identity.PrivacyExportEvidenceKey) (identity.PrivacyExportSealedManifestV1, time.Time, error) {
	return w.requirePrivacyDownloadArchive(ctx, owner, command, keys, nil)
}

// RequireObservedPrivacyDownload rechecks the exact staged ciphertext and
// original publication in the registered native consumption Work. It gives
// no storage locator and must succeed on apply and final commit; a substituted,
// expired or stale observation poisons Work. No storage I/O runs here.
func (w Work) RequireObservedPrivacyDownload(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, keys []identity.PrivacyExportEvidenceKey, observed PrivacyDownloadArchive) (time.Time, error) {
	_, now, err := w.requirePrivacyDownloadArchive(ctx, owner, command, keys, &observed.artifact)
	return now, err
}

func (w Work) requirePrivacyDownloadArchive(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, keys []identity.PrivacyExportEvidenceKey, observed *readyPrivacyDownloadArtifact) (identity.PrivacyExportSealedManifestV1, time.Time, error) {
	var zero identity.PrivacyExportSealedManifestV1
	if err := w.usable(); err != nil {
		return zero, time.Time{}, err
	}
	s := w.state
	if ctx == nil || s.rows != nil || !sameParticipant(owner, s.featureInvocation) ||
		observed == nil && !privacyDownloadIssuanceSelected(s.feature) || observed != nil && (!privacyDownloadConsumptionSelected(s.feature) || !observed.manifest.Valid()) {
		return zero, time.Time{}, w.fail(s.ctx, invalidWork())
	}
	var plan *admittedKernelPlan
	if s.featurePreparationCommand != nil && *s.featurePreparationCommand == command && !s.featureApplying && !s.featureCommitting {
		plan = s.featurePreparationPlan
	} else if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err == nil && s.execution != nil && s.execution.reservation != nil {
		plan = s.execution.reservation.plan
	}
	if plan == nil || plan.binding != s.binding || plan.registry != s.registry || plan.feature == nil ||
		*plan.feature != *s.feature || !privacyDownloadBinding(s.binding, s.feature.Operation) || plan.privacyDownloadGeneration == 0 {
		return zero, time.Time{}, w.fail(s.ctx, invalidWork())
	}
	deadline, ok := s.ctx.Deadline()
	if !ok || s.tx == nil {
		return zero, time.Time{}, w.fail(s.ctx, invalidWork())
	}
	call, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	key := PrivacyExportWorkerJobKey{TenantID: s.binding.TenantID, UserID: s.binding.UserID, ExportID: identity.PrivacyExportJobID(s.binding.RecordID)}
	s.sqlStarted = true
	ready, err := readReadyPrivacyDownloadArtifact(call, s.tx, keys, key, plan.privacyDownloadGeneration)
	if err != nil {
		return zero, time.Time{}, w.fail(call, err)
	}
	previous := s.privacyDownloadArtifact
	if previous.manifest.Valid() && !sameReadyPrivacyDownload(previous, ready) || observed != nil && !sameReadyPrivacyDownload(*observed, ready) {
		return zero, time.Time{}, w.fail(call, identity.ForbiddenError{})
	}
	s.privacyDownloadArtifact = ready
	if s.featureCommitting {
		s.privacyDownloadCommitChecked = true
	}
	return ready.manifest, ready.checkedAt, nil
}

func sameReadyPrivacyDownload(older, current readyPrivacyDownloadArtifact) bool {
	return older.snapshot.Valid() && current.snapshot.Valid() && older.snapshot.Record().Digest == current.snapshot.Record().Digest &&
		older.maximumBytes == current.maximumBytes && older.manifest.Record().Digest == current.manifest.Record().Digest && older.generation == current.generation &&
		older.object == current.object && older.ciphertext == current.ciphertext && older.publishedAt.Equal(current.publishedAt) && !current.checkedAt.Before(older.checkedAt)
}

// Select the current ready artifact from its original identity, journal and
// published object. The caller owns the transaction and its user/job/object
// locks, and must independently check the live session and caller policy.
// A worker lease, object locator and proof claims cannot select the artifact.
// A zero expected generation selects only the job's current primary generation.
func readReadyPrivacyDownloadArtifact(ctx context.Context, tx pgx.Tx, keys []identity.PrivacyExportEvidenceKey, key PrivacyExportWorkerJobKey, expectedGeneration uint64) (readyPrivacyDownloadArtifact, error) {
	var zero readyPrivacyDownloadArtifact
	_, tenantErr := identity.ParseSubjectID(string(key.TenantID))
	_, subjectErr := identity.ParseSubjectID(string(key.UserID))
	_, exportErr := identity.ParsePrivacyExportJobID(string(key.ExportID))
	if ctx == nil || tx == nil || tenantErr != nil || subjectErr != nil || exportErr != nil || len(keys) == 0 || len(keys) > 32 {
		return zero, identity.InvalidInputError{Field: "privacy_export_ready_artifact"}
	}
	tenant, subject, export := string(key.TenantID), string(key.UserID), string(key.ExportID)
	var owner privacyPublicationIdentity
	if err := tx.QueryRow(ctx, lockPrivacyPublicationUserSQL, tenant, subject).Scan(
		&owner.status, &owner.disposition, &owner.version, &owner.authority, &owner.epoch, &owner.hold, &owner.holdVersion); err != nil {
		return zero, readPrivacyWorkerFailure(ctx, err)
	}
	if owner.status != string(identity.StatusActive) || owner.disposition != "idle" || owner.hold {
		return zero, identity.ForbiddenError{}
	}
	var job privacyWorkerJob
	var command, epoch string
	var digest, receiptWire []byte
	var claim, generation *string
	var leaseUntil, deadline *time.Time
	if err := tx.QueryRow(ctx, lockPrivacyWorkerJobSQL, tenant, subject, export).Scan(
		&command, &epoch, &job.status, &digest, &receiptWire, &claim, &generation, &leaseUntil, &deadline); err != nil {
		return zero, readPrivacyWorkerFailure(ctx, err)
	}
	if job.status != identity.PrivacyExportReady || epoch != owner.epoch || generation == nil || claim == nil || leaseUntil == nil || deadline == nil {
		return zero, identity.ForbiddenError{}
	}
	publishedGeneration, err := strconv.ParseUint(*generation, 10, 64)
	if err != nil || publishedGeneration == 0 || strconv.FormatUint(publishedGeneration, 10) != *generation {
		return zero, identity.UnavailableError{}
	}
	if expectedGeneration != 0 && publishedGeneration != expectedGeneration {
		return zero, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(*claim); err != nil || !postgresExactTime(*leaseUntil) || !postgresExactTime(*deadline) || leaseUntil.After(*deadline) {
		return zero, identity.UnavailableError{}
	}
	admission, err := readCommittedPrivacyWorkerReceipt(ctx, tx, key, command)
	if err != nil {
		return zero, err
	}
	snapshot := admission.Snapshot
	if snapshot.ExportID != key.ExportID || snapshot.TenantID != key.TenantID || snapshot.SubjectID != key.UserID || epoch != strconv.FormatUint(snapshot.PrivacyEpoch, 10) ||
		owner.version != strconv.FormatUint(snapshot.IdentityVersion, 10) || owner.authority != strconv.FormatUint(admission.ExpectedAuthorityVersion, 10) {
		return zero, identity.ForbiddenError{}
	}
	job, err = authenticatePrivacyWorkerAdmission(keys, job, admission, receiptWire, digest)
	if err != nil {
		return zero, err
	}
	ready, err := readReadyPrivacyDownloadObject(ctx, tx, job, key, *generation, *claim)
	if err != nil {
		return zero, err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, readFailure(ctx, err)
	}
	if !postgresExactTime(now) || now.Before(ready.publishedAt) || now.UnixMicro() >= ready.manifest.Record().ExpiresAtMicroseconds || ctx.Err() != nil {
		return zero, identity.ForbiddenError{}
	}
	ready.generation, ready.checkedAt = publishedGeneration, now.UTC()
	return ready, nil
}

func readReadyPrivacyDownloadObject(ctx context.Context, tx pgx.Tx, job privacyWorkerJob, key PrivacyExportWorkerJobKey, version, expectedClaim string) (readyPrivacyDownloadArtifact, error) {
	var zero readyPrivacyDownloadArtifact
	var id, claim, epoch, state string
	var objectDigest, snapshotDigest, manifestWire, manifestDigest, ciphertextDigest []byte
	var ciphertextBytes *int64
	var reservedAt time.Time
	var sealedAt, publishedAt *time.Time
	var erasure, erasureGeneration *string
	row := tx.QueryRow(ctx, lockPrivacyPublicationObjectSQL, string(key.ExportID), version, string(key.TenantID), string(key.UserID))
	if err := row.Scan(&id, &objectDigest, &snapshotDigest, &epoch, &claim, &reservedAt, &state, &manifestWire, &manifestDigest,
		&ciphertextBytes, &ciphertextDigest, &sealedAt, &publishedAt, &erasure, &erasureGeneration); err != nil {
		return zero, readPrivacyWorkerFailure(ctx, err)
	}
	if state != "published" || erasure != nil || erasureGeneration != nil {
		return zero, identity.ForbiddenError{}
	}
	snapshot := job.admission.Snapshot
	referenceDigest := sha256.Sum256([]byte(id))
	if _, err := identity.ParseCommandID(id); err != nil || !bytes.Equal(referenceDigest[:], objectDigest) || claim != expectedClaim ||
		epoch != strconv.FormatUint(snapshot.PrivacyEpoch, 10) || !bytes.Equal(snapshotDigest, snapshot.Digest[:]) || ciphertextBytes == nil || *ciphertextBytes < 1 ||
		len(ciphertextDigest) != 32 || !postgresExactTime(reservedAt) || sealedAt == nil || publishedAt == nil || !postgresExactTime(*sealedAt) ||
		!postgresExactTime(*publishedAt) || sealedAt.Before(reservedAt) || publishedAt.Before(*sealedAt) {
		return zero, identity.UnavailableError{}
	}
	var manifest identity.PrivacyExportSealedManifestRecordV1
	if len(manifestWire) == 0 || len(manifestWire) > 65536 || json.Unmarshal(manifestWire, &manifest) != nil || !bytes.Equal(manifestDigest, manifest.Digest[:]) ||
		sealedAt.UnixMicro() < manifest.CreatedAtMicroseconds || publishedAt.UnixMicro() >= manifest.ExpiresAtMicroseconds {
		return zero, identity.UnavailableError{}
	}
	wire, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(wire, manifestWire) {
		return zero, identity.UnavailableError{}
	}
	reservation := PrivacyExportWorkerObjectReservationRecord{ObjectReferenceDigest: referenceDigest, ReservedAt: reservedAt}
	ciphertext := PrivacyExportWorkerCiphertextReceipt{ByteLength: uint64(*ciphertextBytes), Digest: [32]byte(ciphertextDigest)}
	verified, err := authenticatePrivacyWorkerSeal(job, reservation, manifest, ciphertext)
	if err != nil {
		return zero, err
	}
	return readyPrivacyDownloadArtifact{
		snapshot: job.record.Snapshot, manifest: verified, maximumBytes: job.admission.MaximumBytes,
		publishedAt: publishedAt.UTC(), object: PrivacyExportWorkerObjectID(id), ciphertext: ciphertext,
	}, nil
}
