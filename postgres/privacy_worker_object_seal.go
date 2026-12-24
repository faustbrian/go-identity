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

// ErrPrivacyExportWorkerObjectSealOutcomeUnknown reports a seal commit that
// the caller may not have observed. Retry the exact same already-stored object
// evidence; neither this error nor a seal admits publication or download.
var ErrPrivacyExportWorkerObjectSealOutcomeUnknown = errors.New("identity/postgres: privacy export object seal outcome unknown")

// PrivacyExportWorkerCiphertextReceipt is the size and integrity receipt
// produced by a trusted storage writer after storing the exact encrypted
// object. This metadata alone does not establish an object or job state.
type PrivacyExportWorkerCiphertextReceipt struct {
	ByteLength uint64
	Digest     [32]byte
}

// PrivacyExportWorkerRenderedArtifact is the trusted renderer's completed
// portable archive metadata and exact ordered fragment receipts. The worker
// supplies the wrapping key version, not the original admission or expiry.
// Do not mutate Fragments during sealing. It contains no archive bytes.
type PrivacyExportWorkerRenderedArtifact struct {
	Archive              identity.PrivacyExportPortableArchiveV1
	Fragments            []identity.PrivacyExportFragmentV1
	EncryptionKeyVersion uint32
}

func (PrivacyExportWorkerRenderedArtifact) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED privacy export rendered artifact]"))
}

func (PrivacyExportWorkerRenderedArtifact) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

// PrivacyExportWorkerObjectSeal is an opaque committed seal. The zero value
// is invalid; even a valid seal is not current publication authority.
type PrivacyExportWorkerObjectSeal struct {
	value PrivacyExportWorkerObjectSealRecord
}

// PrivacyExportWorkerObjectSealRecord contains private custody metadata for
// trusted workers only, not plaintext or a download capability.
type PrivacyExportWorkerObjectSealRecord struct {
	Reservation    PrivacyExportWorkerObjectReservationRecord
	ManifestDigest [32]byte
	Ciphertext     PrivacyExportWorkerCiphertextReceipt
	SealedAt       time.Time
}

// Record returns committed private custody, not a current-authority read.
func (s PrivacyExportWorkerObjectSeal) Record() (PrivacyExportWorkerObjectSealRecord, bool) {
	return s.value, s.value.Reservation.Generation != 0
}

func (PrivacyExportWorkerObjectSeal) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED privacy export object seal]"))
}

func (PrivacyExportWorkerObjectSealRecord) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED privacy export object seal record]"))
}

func (PrivacyExportWorkerObjectSeal) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

func (PrivacyExportWorkerObjectSealRecord) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

// SealObject retains the authenticated portable manifest and trusted storage
// receipt under the current identity and exact lease. The caller must pass
// the receipt from its acknowledged writer for the same reserved object.
// Same-object exact retries preserve the original seal. No provider I/O or
// job-ready transition occurs, and invalid or uncertain custody is withheld.
func (s *PrivacyExportWorkerStore) SealObject(ctx context.Context, lease PrivacyExportWorkerLease, reservation PrivacyExportWorkerObjectReservation, manifest identity.PrivacyExportSealedManifestV1, ciphertext PrivacyExportWorkerCiphertextReceipt) (PrivacyExportWorkerObjectSeal, error) {
	if !manifest.Valid() {
		return PrivacyExportWorkerObjectSeal{}, invalidPrivacyWorkerInput()
	}
	return s.sealObject(ctx, lease, reservation, ciphertext, manifest, nil)
}

// SealRenderedObject authenticates the trusted writer's completed artifact
// against the original retained admission. It derives the manifest and
// exclusive expiry from the primary reservation time and admitted lifetime,
// so an exact retry cannot extend the lifetime or replace the seal. As with
// SealObject, the writer must first durably install the exact ciphertext.
// This operation does not perform storage I/O or publish the job.
func (s *PrivacyExportWorkerStore) SealRenderedObject(ctx context.Context, lease PrivacyExportWorkerLease, reservation PrivacyExportWorkerObjectReservation, rendered PrivacyExportWorkerRenderedArtifact, ciphertext PrivacyExportWorkerCiphertextReceipt) (PrivacyExportWorkerObjectSeal, error) {
	return s.sealObject(ctx, lease, reservation, ciphertext, identity.PrivacyExportSealedManifestV1{}, &rendered)
}

func (s *PrivacyExportWorkerStore) sealObject(ctx context.Context, lease PrivacyExportWorkerLease, reservation PrivacyExportWorkerObjectReservation,
	ciphertext PrivacyExportWorkerCiphertextReceipt, manifest identity.PrivacyExportSealedManifestV1, rendered *PrivacyExportWorkerRenderedArtifact) (PrivacyExportWorkerObjectSeal, error) {
	var zero PrivacyExportWorkerObjectSeal
	supplied, ok := lease.Record()
	reserved, hasReservation := reservation.Record()
	if s == nil || s.pool == nil || ctx == nil || !ok || !hasReservation || !supplied.Snapshot.Valid() ||
		!validPrivacyWorkerClaim(supplied.Job, supplied.ClaimID) || reserved.Job != supplied.Job || reserved.Generation != supplied.Generation ||
		reserved.ObjectReferenceDigest != sha256.Sum256([]byte(reserved.ObjectID)) || !postgresExactTime(reserved.ReservedAt) {
		return zero, invalidPrivacyWorkerInput()
	}
	if _, err := identity.ParseCommandID(string(reserved.ObjectID)); err != nil {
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
	stored, err := s.readWorkerJob(bounded, tx, supplied.Job)
	if err != nil {
		return zero, err
	}
	if !matchesPrivacyWorkerLease(stored, supplied) {
		return zero, identity.ConflictError{}
	}
	if rendered != nil {
		created := reserved.ReservedAt.UnixMicro()
		manifest, err = stored.evidenceKey.SealExportManifestV1(stored.admission, identity.PrivacyExportSealedManifestSpecV1{
			Fragments: rendered.Fragments, ArchiveDigest: rendered.Archive.Digest, ArchiveByteLength: rendered.Archive.ByteLength,
			EncryptionEnvelopeVersion: 1, EncryptionKeyVersion: rendered.EncryptionKeyVersion,
			ObjectReferenceDigest: reserved.ObjectReferenceDigest, CreatedAtMicroseconds: created,
			ExpiresAtMicroseconds: created + stored.admission.ArtifactTTL.Microseconds(),
		})
		if err != nil {
			return zero, err
		}
	}
	proof := manifest.Record()
	if err := validatePrivacyWorkerSeal(stored, reserved, proof, ciphertext); err != nil {
		return zero, err
	}
	wire, err := json.Marshal(proof)
	if err != nil || len(wire) == 0 || len(wire) > 65536 {
		return zero, invalidPrivacyWorkerInput()
	}
	started := time.Now()
	var now time.Time
	if err := tx.QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, readFailure(bounded, err)
	}
	deadline, err := privacyWorkerSealDeadline(stored.record, proof, now, started)
	if err != nil {
		return zero, err
	}
	mutating, done := context.WithDeadline(bounded, deadline)
	defer done()
	result, changed, err := sealPrivacyWorkerObjectRow(mutating, tx, stored.record, reserved, proof, ciphertext, wire, now)
	if err != nil {
		return zero, err
	}
	var finished time.Time
	if err := tx.QueryRow(mutating, `SELECT clock_timestamp()`).Scan(&finished); err != nil {
		return zero, readFailure(mutating, err)
	}
	if _, err := privacyWorkerSealDeadline(stored.record, proof, finished, started); err != nil {
		return zero, err
	}
	if finished.Before(now) || result.SealedAt.After(finished) {
		return zero, identity.UnavailableError{}
	}
	if err := mutating.Err(); err != nil {
		return zero, err
	}
	if changed {
		if err := tx.Commit(mutating); err != nil {
			return zero, ErrPrivacyExportWorkerObjectSealOutcomeUnknown
		}
		if err := mutating.Err(); err != nil {
			return zero, err
		}
	}
	return PrivacyExportWorkerObjectSeal{value: result}, nil
}

func validatePrivacyWorkerSeal(job privacyWorkerJob, reservation PrivacyExportWorkerObjectReservationRecord, manifest identity.PrivacyExportSealedManifestRecordV1, ciphertext PrivacyExportWorkerCiphertextReceipt) error {
	_, err := authenticatePrivacyWorkerSeal(job, reservation, manifest, ciphertext)
	return err
}

func authenticatePrivacyWorkerSeal(job privacyWorkerJob, reservation PrivacyExportWorkerObjectReservationRecord, manifest identity.PrivacyExportSealedManifestRecordV1, ciphertext PrivacyExportWorkerCiphertextReceipt) (identity.PrivacyExportSealedManifestV1, error) {
	if manifest.ObjectReferenceDigest != reservation.ObjectReferenceDigest || manifest.CreatedAtMicroseconds < reservation.ReservedAt.UnixMicro() ||
		ciphertext.Digest == ([32]byte{}) || ciphertext.Digest == sha256.Sum256(nil) || ciphertext.ByteLength <= manifest.ArchiveByteLength ||
		ciphertext.ByteLength > job.admission.MaximumBytes {
		return identity.PrivacyExportSealedManifestV1{}, invalidPrivacyWorkerInput()
	}
	return job.evidenceKey.VerifyExportManifestV1(job.admission, manifest)
}

func privacyWorkerSealDeadline(lease PrivacyExportWorkerLeaseRecord, manifest identity.PrivacyExportSealedManifestRecordV1, now, started time.Time) (time.Time, error) {
	deadline, err := privacyWorkerFragmentReadDeadline(lease, now, started)
	if err != nil {
		return time.Time{}, err
	}
	// SealObject's caller stamps CreatedAt on its own clock, which may lead
	// database time by identity.MaximumStampLead; the expiry is judged no
	// earlier than now.
	at, err := identity.DeadlineInstant(now, time.UnixMicro(manifest.CreatedAtMicroseconds))
	if err != nil || at.UnixMicro() >= manifest.ExpiresAtMicroseconds {
		return time.Time{}, identity.ConflictError{}
	}
	manifestDeadline := started.Add(time.UnixMicro(manifest.ExpiresAtMicroseconds).Sub(now))
	if manifestDeadline.Before(deadline) {
		deadline = manifestDeadline
	}
	return deadline, nil
}

func sealPrivacyWorkerObjectRow(ctx context.Context, tx pgx.Tx, lease PrivacyExportWorkerLeaseRecord, reserved PrivacyExportWorkerObjectReservationRecord, proof identity.PrivacyExportSealedManifestRecordV1, ciphertext PrivacyExportWorkerCiphertextReceipt, encoded []byte, earliest time.Time) (PrivacyExportWorkerObjectSealRecord, bool, error) {
	var zero PrivacyExportWorkerObjectSealRecord
	job, snapshot := lease.Job, lease.Snapshot.Record()
	generation := strconv.FormatUint(lease.Generation, 10)
	var id, claim, epoch, status string
	var referenceDigest, snapshotDigest, originalManifest, manifestDigest, ciphertextDigest []byte
	var originalBytes *int64
	var reservedAt time.Time
	var sealedAt *time.Time
	err := tx.QueryRow(ctx, readPrivacyWorkerObjectSealSQL, string(job.ExportID), generation, string(job.TenantID), string(job.UserID)).Scan(
		&id, &referenceDigest, &snapshotDigest, &epoch, &claim, &reservedAt, &status, &originalManifest, &manifestDigest, &originalBytes, &ciphertextDigest, &sealedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, false, identity.ConflictError{}
	}
	if err != nil {
		return zero, false, readFailure(ctx, err)
	}
	if id != string(reserved.ObjectID) || claim != string(lease.ClaimID) || epoch != strconv.FormatUint(snapshot.PrivacyEpoch, 10) ||
		!reservedAt.Equal(reserved.ReservedAt) || !bytes.Equal(referenceDigest, reserved.ObjectReferenceDigest[:]) || !bytes.Equal(snapshotDigest, snapshot.Digest[:]) {
		return zero, false, identity.ConflictError{}
	}
	result := PrivacyExportWorkerObjectSealRecord{Reservation: reserved, ManifestDigest: proof.Digest, Ciphertext: ciphertext}
	if status == "sealed" {
		if sealedAt == nil || !postgresExactTime(*sealedAt) || sealedAt.UnixMicro() < proof.CreatedAtMicroseconds || sealedAt.UnixMicro() >= proof.ExpiresAtMicroseconds ||
			originalBytes == nil || *originalBytes != int64(ciphertext.ByteLength) || !bytes.Equal(originalManifest, encoded) ||
			!bytes.Equal(manifestDigest, proof.Digest[:]) || !bytes.Equal(ciphertextDigest, ciphertext.Digest[:]) {
			return zero, false, identity.ConflictError{}
		}
		result.SealedAt = sealedAt.UTC()
		return result, false, nil
	}
	if status != "staging" || originalManifest != nil || manifestDigest != nil || originalBytes != nil || ciphertextDigest != nil || sealedAt != nil {
		return zero, false, identity.ConflictError{}
	}
	expires := time.UnixMicro(proof.ExpiresAtMicroseconds).UTC()
	for _, candidate := range []time.Time{lease.LeaseUntil, lease.Deadline} {
		if candidate.Before(expires) {
			expires = candidate
		}
	}
	err = tx.QueryRow(ctx, writePrivacyWorkerObjectSealSQL, string(job.ExportID), generation, string(job.TenantID), string(job.UserID), id,
		encoded, proof.Digest[:], int64(ciphertext.ByteLength), ciphertext.Digest[:], earliest, expires).Scan(&result.SealedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, false, identity.ConflictError{}
	}
	if err != nil {
		return zero, false, readFailure(ctx, err)
	}
	if !postgresExactTime(result.SealedAt) || result.SealedAt.Before(earliest) || !result.SealedAt.Before(expires) {
		return zero, false, identity.UnavailableError{}
	}
	result.SealedAt = result.SealedAt.UTC()
	return result, true, nil
}

const readPrivacyWorkerObjectSealSQL = `SELECT object_id,object_ref_digest,snapshot_digest,privacy_epoch::text,claim_id,created_at,status,
 manifest_record,manifest_digest,ciphertext_bytes,ciphertext_digest,sealed_at
 FROM identity.privacy_export_objects WHERE export_id=$1 AND worker_generation=$2::numeric
 AND tenant_id=$3 AND user_id=$4 FOR UPDATE`

const writePrivacyWorkerObjectSealSQL = `WITH instant AS (SELECT clock_timestamp() AS now)
UPDATE identity.privacy_export_objects SET status='sealed',manifest_record=$6,manifest_digest=$7,
 ciphertext_bytes=$8,ciphertext_digest=$9,sealed_at=instant.now FROM instant
 WHERE export_id=$1 AND worker_generation=$2::numeric AND tenant_id=$3 AND user_id=$4 AND object_id=$5 AND status='staging'
 AND instant.now>=$10::timestamptz AND instant.now<$11::timestamptz RETURNING sealed_at`
