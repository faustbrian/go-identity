package postgres

import (
	"context"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// PrivacyExportWorkerFragmentReaderConfig supplies the local wrapping keyring
// used at admission, including keys retained for older admitted jobs.
type PrivacyExportWorkerFragmentReaderConfig struct {
	WrappingKeyReference string
	WrappingKeys         map[string][]byte
}

func (PrivacyExportWorkerFragmentReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.PrivacyExportWorkerFragmentReaderConfig(redacted)")
}

func (PrivacyExportWorkerFragmentReaderConfig) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

// PrivacyExportWorkerFragmentReader reproduces staged cuts for a trusted
// processor. It owns a frozen keyring and borrows the primary worker store.
// It cannot select jobs, reproduce journals, or publish artifacts.
type PrivacyExportWorkerFragmentReader struct {
	store  *PrivacyExportWorkerStore
	cipher *privacyExportFragmentCipher
}

// NewPrivacyExportWorkerFragmentReader copies the wrapping keys without opening
// a database transaction. Construction does not prove a lease or job exists.
func NewPrivacyExportWorkerFragmentReader(store *PrivacyExportWorkerStore, config PrivacyExportWorkerFragmentReaderConfig) (*PrivacyExportWorkerFragmentReader, error) {
	if store == nil || store.pool == nil || store.pool.Raw() == nil {
		return nil, invalidPrivacyWorkerInput()
	}
	cipher, err := newPrivacyExportFragmentCipher(config.WrappingKeyReference, config.WrappingKeys)
	if err != nil {
		return nil, err
	}
	return &PrivacyExportWorkerFragmentReader{store: store, cipher: cipher}, nil
}

func (PrivacyExportWorkerFragmentReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.PrivacyExportWorkerFragmentReader(redacted)")
}

func (PrivacyExportWorkerFragmentReader) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

// ReadStaged copies one exact original contributor into caller-owned private
// staging. The sink must be bounded and local, not a public stream or blocking
// external I/O, because the primary user and job are locked during the read.
// Discard all staged bytes on any error, even one after a successful Write.
// Success verifies this retained cut, not publication or download authority.
func (r *PrivacyExportWorkerFragmentReader) ReadStaged(ctx context.Context, lease PrivacyExportWorkerLease, owner string, maximumBytes uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
	if r == nil {
		return identity.PrivacyExportFragmentV1{}, invalidPrivacyWorkerInput()
	}
	return r.store.readStagedFragment(ctx, lease, owner, r.cipher, maximumBytes, sink)
}

// readStagedFragment reopens one exact retained contributor while the primary
// user and job locks protect its current authority. The trusted caller owns
// the sink: it must be bounded, cancellable, private unpublished staging, never
// a public response or blocking external I/O. Discard all staged output on any
// error, including errors after the final chunk. Success is not publication or
// download authority and does not renew or otherwise change the lease.
func (s *PrivacyExportWorkerStore) readStagedFragment(ctx context.Context, lease PrivacyExportWorkerLease, owner string, cipher *privacyExportFragmentCipher, maximumBytes uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
	if cipher == nil || cipher.crypto == nil || sink == nil {
		return identity.PrivacyExportFragmentV1{}, invalidPrivacyWorkerInput()
	}
	return s.readLeasedFragment(ctx, lease, owner, identity.PrivacyExportStagedSubjectV1, maximumBytes,
		func(ctx context.Context, tx pgx.Tx, snapshot identity.PrivacyExportSnapshotV1, limit uint64) (identity.PrivacyExportFragmentV1, error) {
			return readStagedPrivacyExportFragment(ctx, tx, snapshot, owner, cipher, limit, sink)
		})
}

type readPrivacyWorkerFragment func(context.Context, pgx.Tx, identity.PrivacyExportSnapshotV1, uint64) (identity.PrivacyExportFragmentV1, error)

// readLeasedFragment owns the authority, lifetime and transaction shared by
// staged and journal reproduction. The inner read receives only the original
// primary snapshot and the point-in-time lease's remaining budget.
func (s *PrivacyExportWorkerStore) readLeasedFragment(ctx context.Context, lease PrivacyExportWorkerLease, owner string, projection identity.PrivacyExportProjectionV1, maximumBytes uint64, read readPrivacyWorkerFragment) (identity.PrivacyExportFragmentV1, error) {
	var zero identity.PrivacyExportFragmentV1
	record, valid := lease.Record()
	if s == nil || s.pool == nil || s.pool.Raw() == nil || ctx == nil || !valid ||
		!validPrivacyWorkerClaim(record.Job, record.ClaimID) || !record.Snapshot.Valid() ||
		maximumBytes == 0 || maximumBytes > 1<<30 {
		return zero, invalidPrivacyWorkerInput()
	}
	// This preliminary projection check grants no authority; the primary
	// read-back must still authenticate the original admission and exact lease.
	binding, selected := record.Snapshot.Contributor(owner)
	if !selected || binding.ProjectionID != projection {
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
	limit, err := privacyWorkerFragmentLimit(stored, record, owner, projection, maximumBytes)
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
	fragment, err := read(reading, tx, stored.record.Snapshot, limit)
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
func privacyWorkerFragmentLimit(stored privacyWorkerJob, supplied PrivacyExportWorkerLeaseRecord, owner string, projection identity.PrivacyExportProjectionV1, maximumBytes uint64) (uint64, error) {
	if maximumBytes == 0 || maximumBytes > 1<<30 || !supplied.Snapshot.Valid() {
		return 0, invalidPrivacyWorkerInput()
	}
	record := stored.record
	if !matchesPrivacyWorkerLease(stored, supplied) {
		return 0, identity.ConflictError{}
	}
	if record.MaximumBytes == 0 || record.MaximumBytes > 1<<30 {
		return 0, identity.UnavailableError{}
	}
	binding, selected := record.Snapshot.Contributor(owner)
	if !selected || binding.ProjectionID != projection {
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
