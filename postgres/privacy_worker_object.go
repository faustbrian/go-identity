package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ErrPrivacyExportWorkerObjectOutcomeUnknown means the primary did not
// acknowledge reservation commit. Do not write to storage. Retry with the
// same opaque object ID and current lease to observe the retained outcome.
var ErrPrivacyExportWorkerObjectOutcomeUnknown = errors.New("identity/postgres: privacy export object reservation outcome unknown")

// PrivacyExportWorkerObjectID is an opaque private storage identifier, not
// job, download or caller authority. Do not log or publicly expose it.
type PrivacyExportWorkerObjectID string

// NewPrivacyExportWorkerObjectID creates a fresh canonical storage identifier.
func NewPrivacyExportWorkerObjectID() (PrivacyExportWorkerObjectID, error) {
	id, err := identity.NewCommandID()
	return PrivacyExportWorkerObjectID(id), err
}

// PrivacyExportWorkerObjectReservation proves a private retained staging
// reservation was observed under a live lease. It does not publish an
// object, advance the job, or replace a future primary-authority recheck.
type PrivacyExportWorkerObjectReservation struct {
	value  PrivacyExportWorkerObjectReservationRecord
	sealed bool
}

// PrivacyExportWorkerObjectReservationRecord contains private storage
// routing information for the authorized worker only.
type PrivacyExportWorkerObjectReservationRecord struct {
	Job                   PrivacyExportWorkerJobKey
	ObjectID              PrivacyExportWorkerObjectID
	Generation            uint64
	ObjectReferenceDigest [32]byte
	ReservedAt            time.Time
}

// Record returns committed reservation metadata; the zero value fails closed.
func (o PrivacyExportWorkerObjectReservation) Record() (PrivacyExportWorkerObjectReservationRecord, bool) {
	return o.value, o.value.Generation != 0
}

// AlreadySealed reports that the exact reservation already held a seal when
// recovered under the live lease. The worker must recover the original
// ciphertext, never create a replacement if storage is missing.
func (o PrivacyExportWorkerObjectReservation) AlreadySealed() bool {
	return o.sealed
}

func (PrivacyExportWorkerObjectReservation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED privacy export object reservation]"))
}

func (PrivacyExportWorkerObjectReservationRecord) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED privacy export object reservation record]"))
}

func (PrivacyExportWorkerObjectReservation) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

func (PrivacyExportWorkerObjectReservationRecord) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

// ReserveObject stores one private identifier for the exact live job
// generation before storage I/O. It locks and verifies current identity,
// original admission, exact job and lease. A same-ID retry returns original
// custody unchanged, even after sealing; a different ID cannot replace it.
// The job stays running, and a recovered seal does not authorize another write.
func (s *PrivacyExportWorkerStore) ReserveObject(ctx context.Context, lease PrivacyExportWorkerLease, id PrivacyExportWorkerObjectID) (PrivacyExportWorkerObjectReservation, error) {
	var zero PrivacyExportWorkerObjectReservation
	supplied, ok := lease.Record()
	_, idErr := identity.ParseCommandID(string(id))
	if !ok || idErr != nil || !validPrivacyWorkerClaim(supplied.Job, supplied.ClaimID) || !supplied.Snapshot.Valid() ||
		s == nil || s.pool == nil || ctx == nil {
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
	started := time.Now()
	var now time.Time
	if err := tx.QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, readFailure(bounded, err)
	}
	deadline, err := privacyWorkerFragmentReadDeadline(stored.record, now, started)
	if err != nil {
		return zero, err
	}
	mutating, done := context.WithDeadline(bounded, deadline)
	defer done()
	result, changed, err := reservePrivacyWorkerObjectRow(mutating, tx, stored.record, id, now)
	if err != nil {
		return zero, err
	}
	var finished time.Time
	if err := tx.QueryRow(mutating, `SELECT clock_timestamp()`).Scan(&finished); err != nil {
		return zero, readFailure(mutating, err)
	}
	if _, err := privacyWorkerFragmentReadDeadline(stored.record, finished, started); err != nil {
		return zero, err
	}
	if finished.Before(now) || result.value.ReservedAt.After(finished) {
		return zero, identity.UnavailableError{}
	}
	if err := mutating.Err(); err != nil {
		return zero, err
	}
	if changed {
		if err := tx.Commit(mutating); err != nil {
			return zero, ErrPrivacyExportWorkerObjectOutcomeUnknown
		}
		if err := mutating.Err(); err != nil {
			return zero, err
		}
	}
	return result, nil
}

// matchesPrivacyWorkerLease conserves the worker's exact immutable receipt
// and deadline across separately trusted operations.
func matchesPrivacyWorkerLease(stored privacyWorkerJob, supplied PrivacyExportWorkerLeaseRecord) bool {
	return stored.status == identity.PrivacyExportRunning && samePrivacyWorkerLease(stored.record, supplied)
}

func samePrivacyWorkerLease(record, supplied PrivacyExportWorkerLeaseRecord) bool {
	return supplied.Generation != 0 && record.Job == supplied.Job &&
		record.ClaimID == supplied.ClaimID && record.Generation == supplied.Generation &&
		record.LeaseUntil.Equal(supplied.LeaseUntil) && record.Deadline.Equal(supplied.Deadline) &&
		record.Snapshot.Valid() && supplied.Snapshot.Valid() && record.Snapshot.Record().Digest == supplied.Snapshot.Record().Digest &&
		record.MaximumBytes == supplied.MaximumBytes && record.ArtifactTTL == supplied.ArtifactTTL
}

func reservePrivacyWorkerObjectRow(ctx context.Context, tx pgx.Tx, lease PrivacyExportWorkerLeaseRecord, id PrivacyExportWorkerObjectID, earliest time.Time) (PrivacyExportWorkerObjectReservation, bool, error) {
	var zero PrivacyExportWorkerObjectReservation
	job, snapshot := lease.Job, lease.Snapshot.Record()
	result := PrivacyExportWorkerObjectReservation{value: PrivacyExportWorkerObjectReservationRecord{
		Job: job, ObjectID: id, Generation: lease.Generation, ObjectReferenceDigest: sha256.Sum256([]byte(id)),
	}}
	record := &result.value
	expiry := lease.LeaseUntil
	if lease.Deadline.Before(expiry) {
		expiry = lease.Deadline
	}
	generation := strconv.FormatUint(lease.Generation, 10)
	epoch := strconv.FormatUint(snapshot.PrivacyEpoch, 10)
	err := tx.QueryRow(ctx, insertPrivacyWorkerObjectSQL, string(job.TenantID), string(job.UserID), string(job.ExportID), generation,
		string(id), record.ObjectReferenceDigest[:], snapshot.Digest[:], epoch, string(lease.ClaimID), earliest, expiry).Scan(&record.ReservedAt)
	changed := err == nil
	if errors.Is(err, pgx.ErrNoRows) {
		var foundID, claim, status, foundEpoch string
		var referenceDigest, snapshotDigest []byte
		err := tx.QueryRow(ctx, readPrivacyWorkerObjectSQL, string(job.ExportID), generation, string(job.TenantID), string(job.UserID)).Scan(
			&foundID, &referenceDigest, &snapshotDigest, &foundEpoch, &claim, &record.ReservedAt, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return zero, false, identity.ConflictError{}
		}
		if err != nil {
			return zero, false, readFailure(ctx, err)
		}
		if foundID != string(id) || claim != string(lease.ClaimID) || (status != "staging" && status != "sealed") || foundEpoch != epoch ||
			!bytes.Equal(referenceDigest, record.ObjectReferenceDigest[:]) || !bytes.Equal(snapshotDigest, snapshot.Digest[:]) {
			return zero, false, identity.ConflictError{}
		}
		result.sealed = status == "sealed"
	} else if err != nil {
		return zero, false, readFailure(ctx, err)
	}
	if !postgresExactTime(record.ReservedAt) || record.ReservedAt.UnixMicro() < snapshot.RequestedAtMicroseconds || !record.ReservedAt.Before(expiry) {
		return zero, false, identity.UnavailableError{}
	}
	record.ReservedAt = record.ReservedAt.UTC()
	return result, changed, nil
}

const insertPrivacyWorkerObjectSQL = `WITH instant AS (SELECT clock_timestamp() AS now)
INSERT INTO identity.privacy_export_objects(tenant_id,user_id,export_id,worker_generation,
 object_id,object_ref_digest,snapshot_digest,privacy_epoch,claim_id,created_at,status)
SELECT $1,$2,$3,$4::numeric,$5,$6,$7,$8::numeric,$9,instant.now,'staging'
 FROM instant WHERE instant.now>=$10::timestamptz AND instant.now<$11::timestamptz
ON CONFLICT DO NOTHING RETURNING created_at`

const readPrivacyWorkerObjectSQL = `SELECT object_id,object_ref_digest,snapshot_digest,privacy_epoch::text,claim_id,created_at,status
 FROM identity.privacy_export_objects WHERE export_id=$1 AND worker_generation=$2::numeric
 AND tenant_id=$3 AND user_id=$4 FOR UPDATE`
