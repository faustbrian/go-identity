package postgres

import (
	"context"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// PrivacyExportErasureStorage is a trusted local provider. Calls must be
// bounded by ctx and must not detach work, mutate Identity, or keep or reuse
// the supplied locator. DeleteObject must check the supplied hold version
// under the same local serialization that places holds, independently of
// any database connection, and acknowledge only durable absence of the exact
// object. ObserveObjectAbsence is authoritative and not a delete.
// The provider and caller must exclude all writers to the never-reused object
// reservation; this contract does not admit asynchronous remote deletion.
type PrivacyExportErasureStorage interface {
	DeleteObject(context.Context, PrivacyExportErasureFence, PrivacyExportWorkerObjectID) error
	ObserveObjectAbsence(context.Context, PrivacyExportWorkerObjectID) (bool, error)
}

// PrivacyExportErasureFence identifies the exact primary hold version the
// effect provider must still observe as unheld at deletion time.
type PrivacyExportErasureFence struct {
	TenantID         identity.TenantID
	SubjectID        identity.UserID
	LegalHoldVersion uint64
}

type privacyErasureDispatch struct {
	object   PrivacyExportWorkerObjectID
	deadline time.Time
}

type privacyErasureEvidence string

const (
	privacyErasureDeletionAcknowledged privacyErasureEvidence = "delete-acknowledged"
	privacyErasureAbsenceVerified      privacyErasureEvidence = "confirmed-absent"
)

type privacyExportErasureConsumer struct {
	store   *PrivacyExportWorkerStore
	storage PrivacyExportErasureStorage
}

// NewPrivacyExportErasureConsumer consumes already-scheduled erasure for
// staging reservations and sealed archives with the optional attempt schema.
// It requires a storage provider that enforces the hold and writer exclusions;
// it does not schedule requests, start workers, or expose a browser operation.
func NewPrivacyExportErasureConsumer(store *PrivacyExportWorkerStore, storage PrivacyExportErasureStorage) (identity.ExportErasureConsumer, error) {
	if store == nil || store.pool == nil || store.config.MaximumDuration <= 0 || nilQueryDependency(storage) {
		return nil, invalidPrivacyWorkerInput()
	}
	return &privacyExportErasureConsumer{store: store, storage: storage}, nil
}

func (c *privacyExportErasureConsumer) ApplyExportErasure(ctx context.Context, req identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	call, cancel, err := c.prepareErasureCall(ctx, req)
	if err != nil {
		return identity.ExportErasureResult{}, err
	}
	defer cancel()
	// Reserve the one send in a separate committed transaction before I/O.
	// Lost acknowledgement here never grants the in-memory right to send.
	result, dispatch, err := c.armExportErasure(call, req)
	if err != nil || dispatch.object == "" {
		return result, err
	}
	effect, stop := context.WithDeadline(call, dispatch.deadline)
	defer stop()
	fence := PrivacyExportErasureFence{TenantID: req.TenantID, SubjectID: req.SubjectID, LegalHoldVersion: req.LegalHoldVersion}
	// PostgreSQL retains the attempt, not a row lock across storage I/O.
	// The storage-side hold fence remains authoritative if PostgreSQL drops.
	if effect.Err() != nil || c.storage.DeleteObject(effect, fence, dispatch.object) != nil || effect.Err() != nil {
		return result, nil
	}
	return c.completeExportErasure(call, req, result, privacyErasureDeletionAcknowledged)
}

func (c *privacyExportErasureConsumer) ExportErasureStatus(ctx context.Context, req identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	return c.store.ExportErasureStatus(ctx, req)
}

func (c *privacyExportErasureConsumer) ReconcileExportErasure(ctx context.Context, req identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	call, cancel, err := c.prepareErasureCall(ctx, req)
	if err != nil {
		return identity.ExportErasureResult{}, err
	}
	defer cancel()
	result, absent, err := c.observeExportErasureAbsence(call, req)
	if err != nil || !absent {
		return result, err
	}
	return c.completeExportErasure(call, req, result, privacyErasureAbsenceVerified)
}

func (c *privacyExportErasureConsumer) prepareErasureCall(ctx context.Context, req identity.ExportErasureRequest) (context.Context, context.CancelFunc, error) {
	if ctx == nil {
		return nil, nil, invalidPrivacyWorkerInput()
	}
	if err := req.Validate(); err != nil {
		return nil, nil, err
	}
	call, cancel := context.WithTimeout(ctx, c.store.config.MaximumDuration)
	return call, cancel, nil
}

func (c *privacyExportErasureConsumer) openErasureTransaction(ctx context.Context, req identity.ExportErasureRequest) (pgx.Tx, scheduledExportErasure, error) {
	tx, err := c.store.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, scheduledExportErasure{}, readFailure(ctx, err)
	}
	key := PrivacyExportWorkerJobKey{TenantID: req.TenantID, UserID: req.SubjectID, ExportID: req.ExportID}
	row, err := c.store.readScheduledExportErasure(ctx, tx, key, req.ObjectGeneration)
	if err == nil && !sameExportErasureRequest(row.request, req) {
		err = identity.ForbiddenError{}
	}
	if err != nil {
		_ = rollbackPreparation(tx)
		return nil, scheduledExportErasure{}, err
	}
	return tx, row, nil
}

func (c *privacyExportErasureConsumer) observeExportErasureAbsence(ctx context.Context, req identity.ExportErasureRequest) (identity.ExportErasureResult, bool, error) {
	var zero identity.ExportErasureResult
	tx, row, err := c.openErasureTransaction(ctx, req)
	if err != nil {
		return zero, false, err
	}
	if row.result.State == identity.ExportErasureOutcomeUnknown || row.result.State == identity.ExportErasureErased {
		_, err = readExportErasureAttempt(ctx, tx, row)
	}
	closeErr := rollbackPreparation(tx)
	if err != nil {
		return zero, false, err
	}
	if closeErr != nil || ctx.Err() != nil {
		return zero, false, readFailure(ctx, closeErr)
	}
	if row.result.State != identity.ExportErasureOutcomeUnknown || row.owner.hold {
		return row.result, false, nil
	}
	// This observation cannot delete anything. Release all primary locks
	// before invoking storage; finish rechecks the exact attempt and hold.
	absent, err := c.storage.ObserveObjectAbsence(ctx, row.objectID)
	return row.result, err == nil && absent && ctx.Err() == nil, nil
}

func (c *privacyExportErasureConsumer) armExportErasure(ctx context.Context, req identity.ExportErasureRequest) (identity.ExportErasureResult, privacyErasureDispatch, error) {
	var zero identity.ExportErasureResult
	var noDispatch privacyErasureDispatch
	tx, row, err := c.openErasureTransaction(ctx, req)
	if err != nil {
		return zero, noDispatch, err
	}
	defer func() { _ = rollbackPreparation(tx) }()
	if row.result.State != identity.ExportErasurePending {
		if row.result.State == identity.ExportErasureErased || row.result.State == identity.ExportErasureOutcomeUnknown {
			if _, err := readExportErasureAttempt(ctx, tx, row); err != nil {
				return zero, noDispatch, err
			}
		}
		return row.result, noDispatch, nil
	}
	args := exportErasureObjectArguments(row)
	if row.owner.hold {
		if err := moveExportErasureState(ctx, tx, args, "erasure-pending", "retained-encrypted-under-hold"); err != nil {
			return zero, noDispatch, err
		}
		if err := tx.Commit(ctx); err != nil {
			return zero, noDispatch, readFailure(ctx, err)
		}
		row.result.State = identity.ExportErasureRetainedUnderHold
		return row.result, noDispatch, nil
	}
	beforeClock, primaryNow, err := exportErasurePrimaryTime(ctx, tx)
	if err != nil {
		return zero, noDispatch, err
	}
	if row.owner.holdVersion != strconv.FormatUint(req.LegalHoldVersion, 10) || !primaryNow.Before(req.Deadline) {
		return row.result, noDispatch, nil
	}
	attempt := append(exportErasureAttemptFence(req).arguments(), primaryNow)
	if tag, err := tx.Exec(ctx, armExportErasureAttemptSQL, attempt...); err != nil || tag.RowsAffected() != 1 {
		return zero, noDispatch, readFailure(ctx, err)
	}
	if err := moveExportErasureState(ctx, tx, args, "erasure-pending", "erasure-outcome-unknown"); err != nil {
		return zero, noDispatch, err
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, noDispatch, readFailure(ctx, err)
	}
	row.result.State = identity.ExportErasureOutcomeUnknown
	return row.result, privacyErasureDispatch{object: row.objectID, deadline: beforeClock.Add(req.Deadline.Sub(primaryNow))}, nil
}

func (c *privacyExportErasureConsumer) completeExportErasure(ctx context.Context, req identity.ExportErasureRequest, unknown identity.ExportErasureResult, evidence privacyErasureEvidence) (identity.ExportErasureResult, error) {
	tx, row, err := c.openErasureTransaction(ctx, req)
	if err != nil {
		return unknown, nil
	}
	defer func() { _ = rollbackPreparation(tx) }()
	if row.result.State != identity.ExportErasureOutcomeUnknown && row.result.State != identity.ExportErasureErased {
		return row.result, nil
	}
	started, err := readExportErasureAttempt(ctx, tx, row)
	if err != nil {
		return unknown, nil
	}
	if row.result.State == identity.ExportErasureErased || row.owner.hold {
		return row.result, nil
	}
	_, observed, err := exportErasurePrimaryTime(ctx, tx)
	if err != nil || observed.Before(started) {
		return row.result, nil
	}
	if tag, err := tx.Exec(ctx, finishExportErasureAttemptSQL, string(req.OperationID), observed, string(evidence)); err != nil || tag.RowsAffected() != 1 {
		return row.result, nil
	}
	if err := moveExportErasureState(ctx, tx, exportErasureObjectArguments(row), "erasure-outcome-unknown", "erased"); err != nil {
		return row.result, nil
	}
	if err := tx.Commit(ctx); err != nil {
		return row.result, nil
	}
	row.result.State = identity.ExportErasureErased
	return row.result, nil
}

func exportErasurePrimaryTime(ctx context.Context, tx pgx.Tx) (time.Time, time.Time, error) {
	started := time.Now()
	var primary time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&primary); err != nil || !postgresExactTime(primary) {
		return time.Time{}, time.Time{}, readFailure(ctx, err)
	}
	return started, primary, nil
}

func readExportErasureAttempt(ctx context.Context, tx pgx.Tx, row scheduledExportErasure) (time.Time, error) {
	return readPrivacyErasureAttemptEvidence(ctx, tx, exportErasureAttemptFence(row.request), row.result.State == identity.ExportErasureErased)
}

func exportErasureAttemptFence(req identity.ExportErasureRequest) privacyErasureAttemptFence {
	return privacyErasureAttemptFence{
		operation: req.OperationID, export: req.ExportID, objectGeneration: req.ObjectGeneration, generation: req.Generation, hold: req.LegalHoldVersion,
		manifestDigest: req.ManifestDigest, referenceDigest: req.ObjectReferenceDigest, deadline: req.Deadline,
		claim: req.ReservationClaimID, reservedAt: req.ReservedAt, snapshotDigest: req.SnapshotDigest, privacyEpoch: req.PrivacyEpoch,
	}
}

func exportErasureObjectArguments(row scheduledExportErasure) []any {
	req := row.request
	return []any{string(req.ExportID), strconv.FormatUint(req.ObjectGeneration, 10), string(req.TenantID), string(req.SubjectID), string(row.objectID),
		string(req.OperationID), strconv.FormatUint(req.Generation, 10)}
}

func moveExportErasureState(ctx context.Context, tx pgx.Tx, args []any, original, next string) error {
	if tag, err := tx.Exec(ctx, moveExportErasureStateSQL, append(args, original, next)...); err != nil || tag.RowsAffected() != 1 {
		return readFailure(ctx, err)
	}
	return nil
}

const armExportErasureAttemptSQL = `INSERT INTO identity.privacy_export_erasure_attempts
 (operation_id,export_id,object_generation,erasure_generation,legal_hold_version,manifest_digest,object_ref_digest,
  snapshot_digest,privacy_epoch,reservation_claim_id,reserved_at,started_at)
 VALUES($1,$2,$3::numeric,$4::numeric,$5::numeric,$6,$7,$8,$9::numeric,$10,$11,$12)`

const finishExportErasureAttemptSQL = `UPDATE identity.privacy_export_erasure_attempts SET observed_at=$2,evidence=$3
 WHERE operation_id=$1 AND observed_at IS NULL AND evidence IS NULL AND started_at<=$2`

const moveExportErasureStateSQL = `UPDATE identity.privacy_export_objects SET status=$9
 WHERE export_id=$1 AND worker_generation=$2::numeric AND tenant_id=$3 AND user_id=$4 AND object_id=$5
 AND erasure_operation_id=$6 AND erasure_generation=$7::numeric AND status=$8`
