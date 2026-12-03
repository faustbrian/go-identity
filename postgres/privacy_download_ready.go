package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type readyPrivacyDownloadArtifact struct {
	manifest    identity.PrivacyExportSealedManifestV1
	generation  uint64
	publishedAt time.Time
	checkedAt   time.Time
}

// RequireReadyPrivacyDownload selects the unchanged publication stored on the
// primary. Only the exact native issuance participant may call it during its
// original admission, apply or final-commit callback. Selection and all locks
// belong to that callback's Work; this never opens a transaction, exposes the
// object key or renews the session. The caller must enforce current fresh
// session and policy, and verify all signed capability metadata separately.
func (w Work) RequireReadyPrivacyDownload(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, keys []identity.PrivacyExportEvidenceKey) (identity.PrivacyExportSealedManifestV1, time.Time, error) {
	var zero identity.PrivacyExportSealedManifestV1
	if err := w.usable(); err != nil {
		return zero, time.Time{}, err
	}
	s := w.state
	if ctx == nil || s.rows != nil || !privacyDownloadIssuanceSelected(s.feature) || !sameParticipant(owner, s.featureInvocation) {
		return zero, time.Time{}, w.fail(s.ctx, invalidWork())
	}
	var plan *admittedKernelPlan
	if s.featurePreparationCommand != nil && *s.featurePreparationCommand == command && !s.featureApplying && !s.featureCommitting {
		plan = s.featurePreparationPlan
	} else if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err == nil && s.execution != nil && s.execution.reservation != nil {
		plan = s.execution.reservation.plan
	}
	if plan == nil || plan.binding != s.binding || plan.registry != s.registry || plan.feature == nil ||
		*plan.feature != *s.feature || !privacyDownloadIssuanceBinding(s.binding) || plan.privacyDownloadGeneration == 0 {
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
	if previous.manifest.Valid() && (previous.manifest.Record().Digest != ready.manifest.Record().Digest ||
		!previous.publishedAt.Equal(ready.publishedAt) || ready.checkedAt.Before(previous.checkedAt)) {
		return zero, time.Time{}, w.fail(call, identity.ForbiddenError{})
	}
	s.privacyDownloadArtifact = ready
	if s.featureCommitting {
		s.privacyDownloadCommitChecked = true
	}
	return ready.manifest, ready.checkedAt, nil
}

// Select the current ready artifact from its original identity, journal and
// published object. The caller owns the transaction and its user/job/object
// locks, and must independently check the live session and caller policy.
// A worker lease, object locator and proof claims cannot select the artifact.
func readReadyPrivacyDownloadArtifact(ctx context.Context, tx pgx.Tx, keys []identity.PrivacyExportEvidenceKey, key PrivacyExportWorkerJobKey, expectedGeneration uint64) (readyPrivacyDownloadArtifact, error) {
	var zero readyPrivacyDownloadArtifact
	_, tenantErr := identity.ParseSubjectID(string(key.TenantID))
	_, subjectErr := identity.ParseSubjectID(string(key.UserID))
	_, exportErr := identity.ParsePrivacyExportJobID(string(key.ExportID))
	if ctx == nil || tx == nil || expectedGeneration == 0 || tenantErr != nil || subjectErr != nil || exportErr != nil || len(keys) == 0 || len(keys) > 32 {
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
	version := strconv.FormatUint(expectedGeneration, 10)
	if job.status != identity.PrivacyExportReady || epoch != owner.epoch || generation == nil || *generation != version || claim == nil || leaseUntil == nil || deadline == nil {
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
	manifest, publishedAt, err := readReadyPrivacyDownloadObject(ctx, tx, job, key, version, *claim)
	if err != nil {
		return zero, err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, readFailure(ctx, err)
	}
	if !postgresExactTime(now) || now.Before(publishedAt) || now.UnixMicro() >= manifest.Record().ExpiresAtMicroseconds || ctx.Err() != nil {
		return zero, identity.ForbiddenError{}
	}
	return readyPrivacyDownloadArtifact{manifest: manifest, generation: expectedGeneration, publishedAt: publishedAt, checkedAt: now.UTC()}, nil
}

func readReadyPrivacyDownloadObject(ctx context.Context, tx pgx.Tx, job privacyWorkerJob, key PrivacyExportWorkerJobKey, version, expectedClaim string) (identity.PrivacyExportSealedManifestV1, time.Time, error) {
	var zero identity.PrivacyExportSealedManifestV1
	var id, claim, epoch, state string
	var objectDigest, snapshotDigest, manifestWire, manifestDigest, ciphertextDigest []byte
	var ciphertextBytes *int64
	var reservedAt time.Time
	var sealedAt, publishedAt *time.Time
	var erasure, erasureGeneration *string
	row := tx.QueryRow(ctx, lockPrivacyPublicationObjectSQL, string(key.ExportID), version, string(key.TenantID), string(key.UserID))
	if err := row.Scan(&id, &objectDigest, &snapshotDigest, &epoch, &claim, &reservedAt, &state, &manifestWire, &manifestDigest,
		&ciphertextBytes, &ciphertextDigest, &sealedAt, &publishedAt, &erasure, &erasureGeneration); err != nil {
		return zero, time.Time{}, readPrivacyWorkerFailure(ctx, err)
	}
	if state != "published" || erasure != nil || erasureGeneration != nil {
		return zero, time.Time{}, identity.ForbiddenError{}
	}
	snapshot := job.admission.Snapshot
	referenceDigest := sha256.Sum256([]byte(id))
	if _, err := identity.ParseCommandID(id); err != nil || !bytes.Equal(referenceDigest[:], objectDigest) || claim != expectedClaim ||
		epoch != strconv.FormatUint(snapshot.PrivacyEpoch, 10) || !bytes.Equal(snapshotDigest, snapshot.Digest[:]) || ciphertextBytes == nil || *ciphertextBytes < 1 ||
		len(ciphertextDigest) != 32 || !postgresExactTime(reservedAt) || sealedAt == nil || publishedAt == nil || !postgresExactTime(*sealedAt) ||
		!postgresExactTime(*publishedAt) || sealedAt.Before(reservedAt) || publishedAt.Before(*sealedAt) {
		return zero, time.Time{}, identity.UnavailableError{}
	}
	var manifest identity.PrivacyExportSealedManifestRecordV1
	if len(manifestWire) == 0 || len(manifestWire) > 65536 || json.Unmarshal(manifestWire, &manifest) != nil || !bytes.Equal(manifestDigest, manifest.Digest[:]) ||
		sealedAt.UnixMicro() < manifest.CreatedAtMicroseconds || publishedAt.UnixMicro() >= manifest.ExpiresAtMicroseconds {
		return zero, time.Time{}, identity.UnavailableError{}
	}
	wire, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(wire, manifestWire) {
		return zero, time.Time{}, identity.UnavailableError{}
	}
	reservation := PrivacyExportWorkerObjectReservationRecord{ObjectReferenceDigest: referenceDigest, ReservedAt: reservedAt}
	ciphertext := PrivacyExportWorkerCiphertextReceipt{ByteLength: uint64(*ciphertextBytes), Digest: [32]byte(ciphertextDigest)}
	verified, err := authenticatePrivacyWorkerSeal(job, reservation, manifest, ciphertext)
	if err != nil {
		return zero, time.Time{}, err
	}
	return verified, publishedAt.UTC(), nil
}
