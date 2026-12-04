package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ErrPrivacyExportWorkerFailureOutcomeUnknown means the primary did not
// acknowledge failure finalization. Use the same lease to recover its state;
// an uncertain result does not authorize storage cleanup or another effect.
var ErrPrivacyExportWorkerFailureOutcomeUnknown = errors.New("identity/postgres: privacy export failure finalization outcome unknown")

// FailFinalization records a known terminal failure for the exact live worker
// lease, closing publication and scheduling cleanup for its retained objects
// in one transaction. It performs no object-store I/O. Do not use it to turn
// an uncertain storage operation or database acknowledgement into a known
// failure. The original lease can read back a committed failure after it
// expires, without rescheduling cleanup or extending any deadline.
func (s *PrivacyExportWorkerStore) FailFinalization(ctx context.Context, lease PrivacyExportWorkerLease) (identity.PrivacyExportCancelResult, error) {
	var zero identity.PrivacyExportCancelResult
	supplied, ok := lease.Record()
	if s == nil || s.pool == nil || ctx == nil || !ok || !supplied.Snapshot.Valid() || !validPrivacyWorkerClaim(supplied.Job, supplied.ClaimID) {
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
	key := supplied.Job
	owner, err := lockPrivacyExportOwner(bounded, tx, key)
	if err != nil {
		return zero, err
	}
	job, err := readRetainedPrivacyExportJob(bounded, tx, s.config.EvidenceKeys, key)
	if err != nil {
		return zero, err
	}
	if (job.status != identity.PrivacyExportRunning && job.status != identity.PrivacyExportFailed) || !samePrivacyWorkerLease(job.record, supplied) {
		return zero, identity.ConflictError{}
	}
	objects, err := lockPrivacyExportTerminationObjects(bounded, tx, job)
	if err != nil {
		return zero, err
	}
	if job.status == identity.PrivacyExportFailed {
		if err := bounded.Err(); err != nil {
			return zero, err
		}
		return projectPrivacyExportTermination(bounded, tx, key, job.status, objects, owner, time.Time{}, false)
	}

	started := time.Now()
	var now time.Time
	if err := tx.QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, readFailure(bounded, err)
	}
	deadline, err := privacyWorkerFragmentReadDeadline(job.record, now, started)
	if err != nil {
		return zero, err
	}
	mutating, done := context.WithDeadline(bounded, deadline)
	defer done()
	result, err := projectPrivacyExportTermination(mutating, tx, key, identity.PrivacyExportFailed, objects, owner, now.UTC(), true)
	if err != nil {
		return zero, err
	}
	if tag, err := tx.Exec(mutating, updatePrivacyPublicationJobSQL, string(key.ExportID), string(key.TenantID), string(key.UserID),
		string(job.status), string(identity.PrivacyExportFailed), strconv.FormatUint(supplied.Generation, 10)); err != nil || tag.RowsAffected() != 1 {
		return zero, readFailure(mutating, err)
	}
	var finished time.Time
	if err := tx.QueryRow(mutating, `SELECT clock_timestamp()`).Scan(&finished); err != nil {
		return zero, readFailure(mutating, err)
	}
	if _, err := privacyWorkerFragmentReadDeadline(job.record, finished, started); err != nil {
		return zero, err
	}
	if finished.Before(now) {
		return zero, identity.UnavailableError{}
	}
	if err := mutating.Err(); err != nil {
		return zero, err
	}
	if err := tx.Commit(mutating); err != nil || mutating.Err() != nil {
		return zero, ErrPrivacyExportWorkerFailureOutcomeUnknown
	}
	return result, nil
}
