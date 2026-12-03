package postgres

import (
	"context"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// readStagedFragment reopens one exact retained contributor while the primary
// user and job locks protect its current authority. The trusted caller owns
// the sink: it must be bounded, cancellable, private unpublished staging, never
// a public response or blocking external I/O. Discard all staged output on any
// error, including errors after the final chunk. Success is not publication or
// download authority and does not renew or otherwise change the lease.
func (s *PrivacyExportWorkerStore) readStagedFragment(ctx context.Context, lease PrivacyExportWorkerLease, owner string, cipher *privacyExportFragmentCipher, maximumBytes uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
	var zero identity.PrivacyExportFragmentV1
	record, valid := lease.Record()
	if s == nil || s.pool == nil || s.pool.Raw() == nil || ctx == nil || !valid ||
		!validPrivacyWorkerClaim(record.Job, record.ClaimID) || !record.Snapshot.Valid() ||
		maximumBytes == 0 || maximumBytes > 1<<30 || cipher == nil || cipher.crypto == nil || sink == nil {
		return zero, invalidPrivacyWorkerInput()
	}
	// This preliminary projection check grants no authority; the primary
	// read-back must still authenticate the original admission and exact lease.
	binding, selected := record.Snapshot.Contributor(owner)
	if !selected || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		return zero, identity.ErrInvalidPrivacyExportFragment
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
	stored, err := s.readWorkerJob(bounded, tx, record.Job)
	if err != nil {
		return zero, err
	}
	limit, err := privacyWorkerFragmentLimit(stored, record, owner, maximumBytes)
	if err != nil {
		return zero, err
	}

	// Anchor before the clock read so its latency consumes, rather than
	// extends, the remaining primary lease. Add preserves the monotonic clock.
	started := time.Now()
	var primaryNow time.Time
	if err := tx.QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&primaryNow); err != nil {
		return zero, readFailure(bounded, err)
	}
	deadline, err := privacyWorkerFragmentReadDeadline(stored.record, primaryNow, started)
	if err != nil {
		return zero, err
	}
	reading, stop := context.WithDeadline(bounded, deadline)
	defer stop()
	fragment, err := readStagedPrivacyExportFragment(reading, tx, stored.record.Snapshot, owner, cipher, limit, sink)
	if err != nil {
		return zero, err
	}

	// An authenticated last write is not evidence that the lease still covers
	// the completed read. Check the exclusive primary expiry before success.
	var finished time.Time
	if err := tx.QueryRow(reading, `SELECT clock_timestamp()`).Scan(&finished); err != nil {
		return zero, readFailure(reading, err)
	}
	if _, err := privacyWorkerFragmentReadDeadline(stored.record, finished, started); err != nil {
		return zero, err
	}
	if finished.Before(primaryNow) {
		return zero, identity.UnavailableError{}
	}
	if err := reading.Err(); err != nil {
		return zero, err
	}
	return fragment, nil
}

// privacyWorkerFragmentLimit compares the immutable captured lease with the
// primary read-back. The authenticated snapshot digest covers its entire
// identity, epoch, original command and contributor vector, not just the job ID.
func privacyWorkerFragmentLimit(stored privacyWorkerJob, supplied PrivacyExportWorkerLeaseRecord, owner string, maximumBytes uint64) (uint64, error) {
	if maximumBytes == 0 || maximumBytes > 1<<30 || !supplied.Snapshot.Valid() {
		return 0, invalidPrivacyWorkerInput()
	}
	record := stored.record
	if stored.status != identity.PrivacyExportRunning || supplied.Generation == 0 ||
		record.Job != supplied.Job || record.ClaimID != supplied.ClaimID || record.Generation != supplied.Generation ||
		!record.LeaseUntil.Equal(supplied.LeaseUntil) || !record.Deadline.Equal(supplied.Deadline) ||
		!record.Snapshot.Valid() || record.Snapshot.Record().Digest != supplied.Snapshot.Record().Digest ||
		record.MaximumBytes != supplied.MaximumBytes || record.ArtifactTTL != supplied.ArtifactTTL {
		return 0, identity.ConflictError{}
	}
	if record.MaximumBytes == 0 || record.MaximumBytes > 1<<30 {
		return 0, identity.UnavailableError{}
	}
	binding, selected := record.Snapshot.Contributor(owner)
	if !selected || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		return 0, identity.ErrInvalidPrivacyExportFragment
	}
	return min(maximumBytes, record.MaximumBytes), nil
}

func privacyWorkerFragmentReadDeadline(record PrivacyExportWorkerLeaseRecord, primaryNow, started time.Time) (time.Time, error) {
	if !postgresExactTime(primaryNow) || primaryNow.UnixMicro() < record.Snapshot.Record().RequestedAtMicroseconds {
		return time.Time{}, identity.UnavailableError{}
	}
	expiry := record.LeaseUntil
	if record.Deadline.Before(expiry) {
		expiry = record.Deadline
	}
	if !primaryNow.Before(expiry) {
		return time.Time{}, identity.ConflictError{}
	}
	return started.Add(expiry.Sub(primaryNow)), nil
}
