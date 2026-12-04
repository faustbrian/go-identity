package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ErrPrivacyExportHoldResumeOutcomeUnknown means the primary did not
// acknowledge scheduling. Retry with the same object and released hold version;
// an uncertain response cannot authorize an erasure attempt.
var ErrPrivacyExportHoldResumeOutcomeUnknown = errors.New("identity/postgres: privacy export hold resumption outcome unknown")

// ResumeHeldErasure schedules a fresh erasure generation for an already
// denied object under an acknowledged, strictly newer primary hold release.
// The trusted caller supplies the observed release version; this method checks
// it against current primary state. It does not release a hold, renew a retry,
// contact storage, or replace a pending or unknown earlier attempt. The
// storage provider must still independently enforce the released hold fence.
func (s *PrivacyExportWorkerStore) ResumeHeldErasure(ctx context.Context, key PrivacyExportWorkerJobKey, objectGeneration, releasedHoldVersion uint64) (identity.ExportErasureRequest, identity.ExportErasureResult, error) {
	var noRequest identity.ExportErasureRequest
	var noResult identity.ExportErasureResult
	if s == nil || s.pool == nil || ctx == nil || releasedHoldVersion < 2 {
		return noRequest, noResult, invalidPrivacyWorkerInput()
	}
	call, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return noRequest, noResult, readFailure(call, err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	held, err := s.readScheduledExportErasure(call, tx, key, objectGeneration)
	if err != nil {
		return noRequest, noResult, err
	}
	release := strconv.FormatUint(releasedHoldVersion, 10)
	if held.owner.hold || held.owner.holdVersion != release {
		return noRequest, noResult, identity.ConflictError{}
	}
	if held.result.State != identity.ExportErasureRetainedUnderHold {
		// Only resumption advances the erasure generation; the same released
		// hold version reads its existing successor without modifying it.
		if held.request.Generation < 2 || held.request.LegalHoldVersion != releasedHoldVersion {
			return noRequest, noResult, identity.ConflictError{}
		}
		if held.result.State == identity.ExportErasureErased || held.result.State == identity.ExportErasureOutcomeUnknown {
			if _, err := readExportErasureAttempt(call, tx, held); err != nil {
				return noRequest, noResult, err
			}
		}
		if err := call.Err(); err != nil {
			return noRequest, noResult, err
		}
		return held.request, held.result, nil
	}
	if held.request.LegalHoldVersion >= releasedHoldVersion || held.request.Generation == ^uint64(0) {
		return noRequest, noResult, identity.ConflictError{}
	}
	_, now, err := exportErasurePrimaryTime(call, tx)
	if err != nil {
		return noRequest, noResult, err
	}
	next := held.request
	next.OperationID, err = identity.NewCommandID()
	if err != nil || next.OperationID == held.request.OperationID {
		return noRequest, noResult, identity.UnavailableError{}
	}
	next.Generation++
	next.LegalHoldVersion = releasedHoldVersion
	next.Deadline = now.Add(24 * time.Hour)
	if next.Validate() != nil || now.Before(next.ReservedAt) {
		return noRequest, noResult, identity.UnavailableError{}
	}
	tag, err := tx.Exec(call, resumeHeldExportErasureSQL, string(key.ExportID), strconv.FormatUint(objectGeneration, 10),
		string(key.TenantID), string(key.UserID), string(held.request.OperationID), strconv.FormatUint(held.request.Generation, 10),
		strconv.FormatUint(held.request.LegalHoldVersion, 10), string(next.OperationID), release, now, next.Deadline)
	if err != nil {
		return noRequest, noResult, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return noRequest, noResult, identity.ConflictError{}
	}
	if err := call.Err(); err != nil {
		return noRequest, noResult, err
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return noRequest, noResult, ErrPrivacyExportHoldResumeOutcomeUnknown
	}
	return next, identity.ExportErasureResult{OperationID: next.OperationID, Generation: next.Generation, State: identity.ExportErasurePending}, nil
}

// The primary still holds the subject, job and exact object locks. A retained
// generation with an attempt is inconsistent, not permission to send again.
const resumeHeldExportErasureSQL = `UPDATE identity.privacy_export_objects
 SET status='erasure-pending',erasure_operation_id=$8,erasure_generation=erasure_generation+1,
 erasure_legal_hold_version=$9::numeric,erasure_requested_at=$10,erasure_deadline=$11
 WHERE export_id=$1 AND worker_generation=$2::numeric AND tenant_id=$3 AND user_id=$4
 AND status='retained-encrypted-under-hold' AND erasure_operation_id=$5 AND erasure_generation=$6::numeric
 AND erasure_legal_hold_version=$7::numeric AND erasure_requested_at<=$10
 AND NOT EXISTS (SELECT 1 FROM identity.privacy_export_erasure_attempts
  WHERE export_id=$1 AND object_generation=$2::numeric AND erasure_generation=$6::numeric)`
