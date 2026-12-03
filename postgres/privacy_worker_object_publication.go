package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ErrPrivacyExportWorkerPublicationOutcomeUnknown grants no known outcome.
// Observe the same job, original lease and seal without changing evidence.
var ErrPrivacyExportWorkerPublicationOutcomeUnknown = errors.New("identity/postgres: privacy export publication outcome unknown")

// PrivacyExportWorkerPublication is an opaque primary observation of exact
// object custody. It is not a download capability or authority to erase.
type PrivacyExportWorkerPublication struct {
	value PrivacyExportWorkerPublicationRecord
}

// PrivacyExportWorkerPublicationRecord reports the committed private object
// state. Terminal states retain the same requested erasure operation.
type PrivacyExportWorkerPublicationRecord struct {
	State              string
	PublishedAt        time.Time
	ErasureOperationID identity.CommandID
	ErasureGeneration  uint64
}

// Record returns original retained metadata without renewing anything.
func (p PrivacyExportWorkerPublication) Record() (PrivacyExportWorkerPublicationRecord, bool) {
	return p.value, p.value.State != ""
}

func (PrivacyExportWorkerPublication) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED privacy export publication]"))
}

func (PrivacyExportWorkerPublicationRecord) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED privacy export publication record]"))
}

func (PrivacyExportWorkerPublication) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

func (PrivacyExportWorkerPublicationRecord) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

type privacyPublicationIdentity struct {
	status, disposition, version, authority, epoch, holdVersion string
	hold                                                        bool
}

type privacyPublicationObject struct {
	manifest identity.PrivacyExportSealedManifestRecordV1
	result   PrivacyExportWorkerPublicationRecord
}

// PublishObject atomically commits the original sealed object and job-ready
// state only under current primary authority. Proven stale custody is denied
// and scheduled for erasure or retained under legal hold. The method does no
// object-store I/O. It requires the optional publication schema.
func (s *PrivacyExportWorkerStore) PublishObject(ctx context.Context, lease PrivacyExportWorkerLease, seal PrivacyExportWorkerObjectSeal) (PrivacyExportWorkerPublication, error) {
	var zero PrivacyExportWorkerPublication
	supplied, ok := lease.Record()
	sealed, hasSeal := seal.Record()
	if s == nil || s.pool == nil || ctx == nil || !ok || !hasSeal || !supplied.Snapshot.Valid() ||
		!validPrivacyWorkerClaim(supplied.Job, supplied.ClaimID) || sealed.Reservation.Job != supplied.Job ||
		sealed.Reservation.Generation != supplied.Generation || !postgresExactTime(sealed.SealedAt) ||
		sealed.Reservation.ObjectReferenceDigest != sha256.Sum256([]byte(sealed.Reservation.ObjectID)) {
		return zero, invalidPrivacyWorkerInput()
	}
	if _, err := identity.ParseCommandID(string(sealed.Reservation.ObjectID)); err != nil {
		return zero, invalidPrivacyWorkerInput()
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readFailure(bounded, err)
	}
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), s.config.MaximumDuration)
		defer done()
		_ = tx.Rollback(cleanup)
	}()
	owner, job, err := s.lockPrivacyPublicationJob(bounded, tx, supplied)
	if err != nil {
		return zero, err
	}
	object, err := readPrivacyPublicationObject(bounded, tx, job, supplied, sealed)
	if err != nil {
		return zero, err
	}
	if object.result.ErasureOperationID != "" {
		if err := bounded.Err(); err != nil {
			return zero, err
		}
		return PrivacyExportWorkerPublication{value: object.result}, nil
	}
	started := time.Now()
	var now time.Time
	if err := tx.QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, readFailure(bounded, err)
	}
	if !postgresExactTime(now) || now.Before(sealed.SealedAt) || (!object.result.PublishedAt.IsZero() && now.Before(object.result.PublishedAt)) {
		return zero, identity.UnavailableError{}
	}
	reason, nextJob, err := decidePrivacyPublication(owner, job, object, supplied, now)
	if err != nil {
		return zero, err
	}
	result := object.result
	if reason == "" && result.State == "published" {
		if err := bounded.Err(); err != nil {
			return zero, err
		}
		return PrivacyExportWorkerPublication{value: result}, nil
	}
	key := supplied.Job
	commitContext := bounded
	if reason == "" {
		deadline, err := privacyWorkerSealDeadline(supplied, object.manifest, now, started)
		if err != nil {
			return zero, err
		}
		mutating, done := context.WithDeadline(bounded, deadline)
		defer done()
		commitContext = mutating
		primaryDeadline := now.Add(deadline.Sub(started))
		if err := tx.QueryRow(mutating, publishPrivacyWorkerObjectSQL, string(key.ExportID), strconv.FormatUint(supplied.Generation, 10),
			string(key.TenantID), string(key.UserID), string(sealed.Reservation.ObjectID), now, primaryDeadline).Scan(&result.PublishedAt); err != nil {
			return zero, readFailure(mutating, err)
		}
		result.PublishedAt = result.PublishedAt.UTC()
		result.State = "published"
	} else {
		result.State = "erasure-pending"
		if owner.hold {
			result.State = "retained-encrypted-under-hold"
		}
		result.ErasureOperationID, err = identity.NewCommandID()
		if err != nil {
			return zero, identity.UnavailableError{}
		}
		result.ErasureGeneration = 1
		if tag, err := tx.Exec(bounded, requestPrivacyPublicationErasureSQL, string(key.ExportID), strconv.FormatUint(supplied.Generation, 10),
			string(key.TenantID), string(key.UserID), string(sealed.Reservation.ObjectID), result.State,
			string(result.ErasureOperationID), reason, now, now.Add(24*time.Hour), owner.holdVersion, object.result.State); err != nil || tag.RowsAffected() != 1 {
			return zero, readFailure(bounded, err)
		}
	}
	if nextJob != job.status {
		if tag, err := tx.Exec(commitContext, updatePrivacyPublicationJobSQL, string(key.ExportID), string(key.TenantID), string(key.UserID),
			string(job.status), string(nextJob), strconv.FormatUint(supplied.Generation, 10)); err != nil || tag.RowsAffected() != 1 {
			return zero, readFailure(commitContext, err)
		}
	}
	var finished time.Time
	if err := tx.QueryRow(commitContext, `SELECT clock_timestamp()`).Scan(&finished); err != nil {
		return zero, readFailure(commitContext, err)
	}
	if !postgresExactTime(finished) || finished.Before(now) || result.PublishedAt.After(finished) {
		return zero, identity.UnavailableError{}
	}
	if reason == "" {
		if _, err := privacyWorkerSealDeadline(supplied, object.manifest, finished, started); err != nil {
			return zero, err
		}
	}
	if err := commitContext.Err(); err != nil {
		return zero, err
	}
	if err := tx.Commit(commitContext); err != nil {
		return zero, ErrPrivacyExportWorkerPublicationOutcomeUnknown
	}
	if err := commitContext.Err(); err != nil {
		return zero, ErrPrivacyExportWorkerPublicationOutcomeUnknown
	}
	return PrivacyExportWorkerPublication{value: result}, nil
}

func decidePrivacyPublication(owner privacyPublicationIdentity, job privacyWorkerJob, object privacyPublicationObject, supplied PrivacyExportWorkerLeaseRecord, now time.Time) (string, identity.PrivacyExportStatus, error) {
	if job.record.Generation > supplied.Generation {
		return "losing-generation", job.status, nil
	}
	switch job.status {
	case identity.PrivacyExportFailed, identity.PrivacyExportCancelled, identity.PrivacyExportExpired:
		return "job-terminated", job.status, nil
	case identity.PrivacyExportRunning:
		if object.result.State != "sealed" {
			return "", job.status, identity.ConflictError{}
		}
	case identity.PrivacyExportReady:
		if object.result.State != "published" {
			return "", job.status, identity.ConflictError{}
		}
	default:
		return "", job.status, identity.ConflictError{}
	}
	snapshot := job.admission.Snapshot
	if owner.status != string(identity.StatusActive) || owner.disposition != "idle" ||
		owner.epoch != strconv.FormatUint(snapshot.PrivacyEpoch, 10) || owner.version != strconv.FormatUint(snapshot.IdentityVersion, 10) ||
		owner.authority != strconv.FormatUint(job.admission.ExpectedAuthorityVersion, 10) {
		return "authority-changed", identity.PrivacyExportCancelled, nil
	}
	if owner.hold {
		return "legal-hold", identity.PrivacyExportCancelled, nil
	}
	if now.UnixMicro() >= object.manifest.ExpiresAtMicroseconds ||
		(job.status == identity.PrivacyExportRunning && (!now.Before(supplied.LeaseUntil) || !now.Before(supplied.Deadline))) {
		return "lifetime-expired", identity.PrivacyExportExpired, nil
	}
	return "", identity.PrivacyExportReady, nil
}

// Match the exact previously authenticated object even if the current primary
// fence now denies publication. A denial alone cannot authorize erasure.
func (s *PrivacyExportWorkerStore) lockPrivacyPublicationJob(ctx context.Context, tx pgx.Tx, supplied PrivacyExportWorkerLeaseRecord) (privacyPublicationIdentity, privacyWorkerJob, error) {
	key := supplied.Job
	var owner privacyPublicationIdentity
	var job privacyWorkerJob
	if err := tx.QueryRow(ctx, lockPrivacyPublicationUserSQL, string(key.TenantID), string(key.UserID)).Scan(
		&owner.status, &owner.disposition, &owner.version, &owner.authority, &owner.epoch, &owner.hold, &owner.holdVersion); err != nil {
		return owner, job, readPrivacyWorkerFailure(ctx, err)
	}
	var command, epoch string
	var digest, receiptWire []byte
	var claim, generation *string
	var leaseUntil, deadline *time.Time
	if err := tx.QueryRow(ctx, lockPrivacyWorkerJobSQL, string(key.TenantID), string(key.UserID), string(key.ExportID)).Scan(
		&command, &epoch, &job.status, &digest, &receiptWire, &claim, &generation, &leaseUntil, &deadline); err != nil {
		return owner, job, readPrivacyWorkerFailure(ctx, err)
	}
	if claim == nil || generation == nil || leaseUntil == nil || deadline == nil || !postgresExactTime(*leaseUntil) || !postgresExactTime(*deadline) || leaseUntil.After(*deadline) {
		return owner, job, identity.ConflictError{}
	}
	value, err := strconv.ParseUint(*generation, 10, 64)
	if err != nil || value < supplied.Generation {
		return owner, job, identity.ConflictError{}
	}
	if value == supplied.Generation && (*claim != string(supplied.ClaimID) || !leaseUntil.Equal(supplied.LeaseUntil) || !deadline.Equal(supplied.Deadline)) {
		// A heartbeat's changed lease token cannot delete its own live object.
		return owner, job, identity.ConflictError{}
	}
	job.record = PrivacyExportWorkerLeaseRecord{Job: key, Generation: value}
	receipt, err := readCommittedPrivacyWorkerReceipt(ctx, tx, key, command)
	if err != nil {
		return owner, job, err
	}
	snapshot := supplied.Snapshot.Record()
	if receipt.Snapshot.ExportID != key.ExportID || epoch != strconv.FormatUint(receipt.Snapshot.PrivacyEpoch, 10) ||
		receipt.Snapshot.Digest != snapshot.Digest || supplied.MaximumBytes != receipt.MaximumBytes || supplied.ArtifactTTL != receipt.ArtifactTTL {
		return owner, job, identity.ConflictError{}
	}
	job, err = s.authenticatePrivacyWorkerAdmission(job, receipt, receiptWire, digest)
	return owner, job, err
}

func readPrivacyPublicationObject(ctx context.Context, tx pgx.Tx, job privacyWorkerJob, lease PrivacyExportWorkerLeaseRecord, sealed PrivacyExportWorkerObjectSealRecord) (privacyPublicationObject, error) {
	var object privacyPublicationObject
	var id, claim, epoch string
	var referenceDigest, snapshotDigest, manifestWire, manifestDigest, ciphertextDigest []byte
	var originalBytes *int64
	var reservedAt time.Time
	var sealedAt, publishedAt *time.Time
	var operation, generation *string
	key, original := lease.Job, job.admission.Snapshot
	row := tx.QueryRow(ctx, lockPrivacyPublicationObjectSQL, string(key.ExportID), strconv.FormatUint(lease.Generation, 10), string(key.TenantID), string(key.UserID))
	if err := row.Scan(&id, &referenceDigest, &snapshotDigest, &epoch, &claim, &reservedAt, &object.result.State, &manifestWire, &manifestDigest,
		&originalBytes, &ciphertextDigest, &sealedAt, &publishedAt, &operation, &generation); err != nil {
		return object, readPrivacyWorkerFailure(ctx, err)
	}
	reserved := sealed.Reservation
	if id != string(reserved.ObjectID) || claim != string(lease.ClaimID) || epoch != strconv.FormatUint(original.PrivacyEpoch, 10) ||
		!reservedAt.Equal(reserved.ReservedAt) || !bytes.Equal(referenceDigest, reserved.ObjectReferenceDigest[:]) || !bytes.Equal(snapshotDigest, original.Digest[:]) ||
		sealedAt == nil || !sealedAt.Equal(sealed.SealedAt) || !bytes.Equal(manifestDigest, sealed.ManifestDigest[:]) || originalBytes == nil ||
		*originalBytes < 1 || uint64(*originalBytes) != sealed.Ciphertext.ByteLength || !bytes.Equal(ciphertextDigest, sealed.Ciphertext.Digest[:]) {
		return object, identity.ConflictError{}
	}
	if len(manifestWire) == 0 || len(manifestWire) > 65536 || json.Unmarshal(manifestWire, &object.manifest) != nil ||
		object.manifest.Digest != sealed.ManifestDigest || sealed.SealedAt.UnixMicro() < object.manifest.CreatedAtMicroseconds ||
		sealed.SealedAt.UnixMicro() >= object.manifest.ExpiresAtMicroseconds {
		return object, identity.UnavailableError{}
	}
	canonical, err := json.Marshal(object.manifest)
	if err != nil || !bytes.Equal(canonical, manifestWire) {
		return object, identity.UnavailableError{}
	}
	if err := validatePrivacyWorkerSeal(job, reserved, object.manifest, sealed.Ciphertext); err != nil {
		return object, err
	}
	if publishedAt != nil {
		if !postgresExactTime(*publishedAt) || publishedAt.Before(sealed.SealedAt) || publishedAt.UnixMicro() >= object.manifest.ExpiresAtMicroseconds {
			return object, identity.UnavailableError{}
		}
		object.result.PublishedAt = publishedAt.UTC()
	}
	switch object.result.State {
	case "sealed", "published":
		if operation != nil || generation != nil || (publishedAt != nil) != (object.result.State == "published") {
			return object, identity.UnavailableError{}
		}
	case "erasure-pending", "erasure-outcome-unknown", "erased", "retained-encrypted-under-hold":
		if operation == nil || generation == nil {
			return object, identity.UnavailableError{}
		}
		var err error
		object.result.ErasureOperationID, err = identity.ParseCommandID(*operation)
		if err != nil {
			return object, identity.UnavailableError{}
		}
		object.result.ErasureGeneration, err = strconv.ParseUint(*generation, 10, 64)
		if err != nil || object.result.ErasureGeneration == 0 {
			return object, identity.UnavailableError{}
		}
	default:
		return object, identity.ConflictError{}
	}
	return object, nil
}

const lockPrivacyPublicationUserSQL = `SELECT status,privacy_disposition,version::text,authority_version::text,privacy_epoch::text,
 legal_hold,legal_hold_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`

const lockPrivacyPublicationObjectSQL = `SELECT object_id,object_ref_digest,snapshot_digest,privacy_epoch::text,claim_id,created_at,status,
 manifest_record,manifest_digest,ciphertext_bytes,ciphertext_digest,sealed_at,published_at,erasure_operation_id,erasure_generation::text
 FROM identity.privacy_export_objects WHERE export_id=$1 AND worker_generation=$2::numeric
 AND tenant_id=$3 AND user_id=$4 FOR UPDATE`

const publishPrivacyWorkerObjectSQL = `WITH instant AS (SELECT clock_timestamp() AS now)
UPDATE identity.privacy_export_objects SET status='published',published_at=instant.now FROM instant
 WHERE export_id=$1 AND worker_generation=$2::numeric AND tenant_id=$3 AND user_id=$4 AND object_id=$5 AND status='sealed'
 AND instant.now>=$6::timestamptz AND instant.now<$7::timestamptz RETURNING published_at`

const requestPrivacyPublicationErasureSQL = `UPDATE identity.privacy_export_objects SET status=$6,erasure_operation_id=$7,erasure_generation=1,
 erasure_reason=$8,erasure_requested_at=$9,erasure_deadline=$10,erasure_legal_hold_version=$11::numeric
 WHERE export_id=$1 AND worker_generation=$2::numeric AND tenant_id=$3 AND user_id=$4 AND object_id=$5 AND status=$12
 AND status IN ('sealed','published') AND erasure_operation_id IS NULL`

const updatePrivacyPublicationJobSQL = `UPDATE identity.privacy_export_jobs SET status=$5
 WHERE export_id=$1 AND (tenant_id::text,user_id::text) IS NOT DISTINCT FROM ($2::text,$3::text) AND status=$4 AND worker_generation=$6::numeric`
