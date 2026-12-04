package postgres

import (
	"context"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// Each generation owns at most one reservation. Keep a database-enforced
// finite history before enabling any successor that can take over work.
const privacyExportCancellationGenerationLimit = 32

// applyPrivacyExportCancellation borrows the caller's primary transaction.
// The caller owns authorization, audit and acknowledgement. A returned
// projection is provisional until the exact transaction has committed.
func applyPrivacyExportCancellation(ctx context.Context, tx pgx.Tx, keys []identity.PrivacyExportEvidenceKey, key PrivacyExportWorkerJobKey, expectedVersion uint64) (identity.PrivacyExportCancelResult, error) {
	var zero identity.PrivacyExportCancelResult
	if ctx == nil || tx == nil || !validPrivacyWorkerJobKey(key) || expectedVersion == 0 || len(keys) == 0 || len(keys) > 32 {
		return zero, identity.InvalidInputError{Field: "privacy_export_cancel"}
	}
	owner, err := lockPrivacyExportOwner(ctx, tx, key)
	if err != nil {
		return zero, err
	}
	job, err := readRetainedPrivacyExportJob(ctx, tx, keys, key)
	if err != nil {
		return zero, err
	}
	if expectedVersion != max(1, job.record.Generation) {
		return zero, identity.ConflictError{}
	}
	return cancelLockedPrivacyExport(ctx, tx, job, owner)
}

func cancelLockedPrivacyExport(ctx context.Context, tx pgx.Tx, job privacyWorkerJob, owner privacyPublicationIdentity) (identity.PrivacyExportCancelResult, error) {
	var zero identity.PrivacyExportCancelResult
	key := job.record.Job
	target := job.status
	switch job.status {
	case identity.PrivacyExportQueued, identity.PrivacyExportRunning, identity.PrivacyExportReady:
		target = identity.PrivacyExportCancelled
	case identity.PrivacyExportCancelled, identity.PrivacyExportFailed, identity.PrivacyExportExpired:
		// Preserve the original terminal outcome and its cleanup identities.
	default:
		return zero, identity.UnavailableError{}
	}
	objects, err := lockPrivacyExportTerminationObjects(ctx, tx, job)
	if err != nil {
		return zero, err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil || !postgresExactTime(now) {
		return zero, readFailure(ctx, err)
	}
	result, err := projectPrivacyExportTermination(ctx, tx, key, target, objects, owner, now.UTC(), true)
	if err != nil {
		return zero, err
	}
	if target != job.status {
		var workerGeneration any
		if job.record.Generation != 0 {
			workerGeneration = strconv.FormatUint(job.record.Generation, 10)
		}
		tag, err := tx.Exec(ctx, cancelRetainedPrivacyExportJobSQL, string(key.ExportID), string(key.TenantID), string(key.UserID), string(job.status), workerGeneration)
		if err != nil || tag.RowsAffected() != 1 {
			return zero, readFailure(ctx, err)
		}
	}
	if ctx.Err() != nil {
		return zero, readFailure(ctx, ctx.Err())
	}
	return result, nil
}

type privacyExportTerminationObject struct {
	generation uint64
	status     identity.PrivacyExportStatusResult
}

func lockPrivacyExportTerminationObjects(ctx context.Context, tx pgx.Tx, job privacyWorkerJob) ([]privacyExportTerminationObject, error) {
	generations, err := lockPrivacyExportCancellationGenerations(ctx, tx, job)
	if err != nil {
		return nil, err
	}
	// Authenticate all retained rows before writing. A stale manifest or
	// substituted reservation cannot authorize cleanup.
	objects := make([]privacyExportTerminationObject, len(generations))
	for i, generation := range generations {
		object := &objects[i]
		object.generation = generation
		if err := readPrivacyExportStatusObject(ctx, tx, job, generation, &object.status); err != nil {
			return nil, err
		}
		if object.status.ObjectState == "" || (generation == job.record.Generation && job.status == identity.PrivacyExportReady && object.status.ObjectState != "published") {
			return nil, identity.UnavailableError{}
		}
	}
	return objects, nil
}

func projectPrivacyExportTermination(ctx context.Context, tx pgx.Tx, key PrivacyExportWorkerJobKey, target identity.PrivacyExportStatus, objects []privacyExportTerminationObject, owner privacyPublicationIdentity, now time.Time, allowSchedule bool) (identity.PrivacyExportCancelResult, error) {
	var zero identity.PrivacyExportCancelResult
	result := identity.PrivacyExportCancelResult{Status: target, ErasureStatus: identity.PrivacyExportErasureNotRequired}
	for i := range objects {
		object := &objects[i]
		if object.status.ErasureOperation == nil {
			if !allowSchedule {
				return zero, identity.UnavailableError{}
			}
			if err := schedulePrivacyExportCancellationObject(ctx, tx, key, object.generation, &object.status, owner, now); err != nil {
				return zero, err
			}
		}
		// Prefer unresolved cleanup; ties prefer the newest generation, as
		// in job status reads when the current generation is equally pending.
		if privacyExportCancellationRank(object.status.ErasureStatus) >= privacyExportCancellationRank(result.ErasureStatus) {
			result.ErasureStatus, result.ErasureOperation = object.status.ErasureStatus, object.status.ErasureOperation
		}
	}
	if result.Validate() != nil {
		return zero, identity.UnavailableError{}
	}
	return result, nil
}

func lockPrivacyExportCancellationGenerations(ctx context.Context, tx pgx.Tx, job privacyWorkerJob) ([]uint64, error) {
	key := job.record.Job
	rows, err := tx.Query(ctx, lockPrivacyExportCancellationGenerationsSQL, string(key.ExportID), string(key.TenantID), string(key.UserID), privacyExportCancellationGenerationLimit+1)
	if err != nil {
		return nil, readFailure(ctx, err)
	}
	defer rows.Close()
	generations := make([]uint64, 0, privacyExportCancellationGenerationLimit)
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, readFailure(ctx, err)
		}
		generation, err := strconv.ParseUint(value, 10, 64)
		if err != nil || generation == 0 || generation > privacyExportCancellationGenerationLimit ||
			generation > job.record.Generation || len(generations) >= privacyExportCancellationGenerationLimit {
			return nil, identity.UnavailableError{}
		}
		generations = append(generations, generation)
	}
	if err := rows.Err(); err != nil {
		return nil, readFailure(ctx, err)
	}
	if job.status == identity.PrivacyExportReady && (len(generations) == 0 || generations[len(generations)-1] != job.record.Generation) {
		return nil, identity.UnavailableError{}
	}
	return generations, nil
}

func schedulePrivacyExportCancellationObject(ctx context.Context, tx pgx.Tx, key PrivacyExportWorkerJobKey, generation uint64, object *identity.PrivacyExportStatusResult, owner privacyPublicationIdentity, now time.Time) error {
	state, reason := identity.PrivacyExportErasurePending, "job-terminated"
	if owner.hold {
		state, reason = identity.PrivacyExportErasureRetainedUnderHold, "legal-hold"
	}
	operation, err := identity.NewCommandID()
	if err != nil {
		return identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, schedulePrivacyExportCancellationObjectSQL, string(key.ExportID), strconv.FormatUint(generation, 10),
		string(key.TenantID), string(key.UserID), object.ObjectState, string(state), string(operation),
		reason, now, now.Add(24*time.Hour), owner.holdVersion)
	if err != nil || tag.RowsAffected() != 1 {
		return readFailure(ctx, err)
	}
	object.ErasureStatus = state
	object.ErasureOperation = &identity.PrivacyExportErasureOperation{
		OperationID: operation, Generation: 1, ReconciliationRequired: state == identity.PrivacyExportErasurePending,
	}
	return nil
}

func privacyExportCancellationRank(status identity.PrivacyExportErasureStatus) int {
	switch status {
	case identity.PrivacyExportErasureOutcomeUnknown:
		return 4
	case identity.PrivacyExportErasurePending:
		return 3
	case identity.PrivacyExportErasureRetainedUnderHold:
		return 2
	case identity.PrivacyExportErasureErased:
		return 1
	default:
		return 0
	}
}

const lockPrivacyExportCancellationGenerationsSQL = `SELECT o.worker_generation::text FROM identity.privacy_export_objects o
 WHERE o.export_id=$1 AND o.tenant_id=$2 AND o.user_id=$3 ORDER BY o.worker_generation LIMIT $4 FOR UPDATE`

const schedulePrivacyExportCancellationObjectSQL = `UPDATE identity.privacy_export_objects
 SET status=$6,erasure_operation_id=$7,erasure_generation=1,erasure_reason=$8,
 erasure_requested_at=$9,erasure_deadline=$10,erasure_legal_hold_version=$11::numeric
 WHERE export_id=$1 AND worker_generation=$2::numeric AND tenant_id=$3 AND user_id=$4 AND status=$5
 AND status IN ('staging','sealed','published') AND erasure_operation_id IS NULL`

const cancelRetainedPrivacyExportJobSQL = `UPDATE identity.privacy_export_jobs SET status='cancelled'
 WHERE export_id=$1 AND (tenant_id::text,user_id::text) IS NOT DISTINCT FROM ($2::text,$3::text)
 AND status=$4 AND worker_generation IS NOT DISTINCT FROM $5::numeric`
