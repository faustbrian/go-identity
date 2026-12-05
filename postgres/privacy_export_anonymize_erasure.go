package postgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeExportErasure preserves an existing scheduled request and its
// authenticated primary outcome. It is private worker data, not deletion
// authority, a public status projection, or cascade completion evidence.
type UserAnonymizeExportErasure struct {
	Request identity.ExportErasureRequest
	Result  identity.ExportErasureResult
}

// ReadAnonymizedExportErasures returns every existing scheduled object of one
// older export in ascending object-generation order (at most 32). The exact
// cascade must remain pending/current and the export must already be denied.
// Original reservation/seal and unknown/erased attempt evidence are checked
// under the native user, cascade, job and object locks. An unscheduled object,
// foreign export or incomplete custody fails the whole read, not an empty or
// partial result. Empty means this exact authenticated job has no objects.
// This bounded read changes no rows, storage or cascade state.
func (s *PrivacyExportWorkerStore) ReadAnonymizedExportErasures(ctx context.Context, scope UserAnonymizeExportScope, exportID identity.PrivacyExportJobID) ([]UserAnonymizeExportErasure, error) {
	key := PrivacyExportWorkerJobKey{TenantID: scope.TenantID, UserID: scope.UserID, ExportID: exportID}
	if s == nil || s.pool == nil || ctx == nil || s.config.MaximumDuration <= 0 || !validAnonymizedExportErasureScope(scope, key) {
		return nil, invalidPrivacyWorkerInput()
	}
	call, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, readFailure(call, err)
	}
	defer func() {
		if tx != nil {
			_ = rollbackPreparation(tx)
		}
	}()
	job, owner, err := s.readAnonymizedExportErasureJob(call, tx, scope, key)
	if err != nil {
		return nil, err
	}
	generations, err := lockPrivacyExportCancellationGenerations(call, tx, job)
	if err != nil {
		return nil, err
	}
	result := make([]UserAnonymizeExportErasure, 0, len(generations))
	for _, generation := range generations {
		observed, err := readAnonymizedExportErasureObject(call, tx, job, owner, generation)
		if err != nil {
			return nil, err
		}
		result = append(result, UserAnonymizeExportErasure{Request: observed.request, Result: observed.result})
	}
	rollbackErr := rollbackPreparation(tx)
	tx = nil
	if rollbackErr != nil || call.Err() != nil {
		return nil, readFailure(call, rollbackErr)
	}
	return result, nil
}

// ConfirmInitialAnonymizedArchiveErasure checks whether the exact original
// pending request in this current cascade may initialize an absent or matching
// local version-1 unheld subject fence. Both sealed archives and native staging
// reservations retain their original custody. The primary must still be unheld
// at version 1, with no attempt and a live send deadline. This bounded read
// grants no IO or deletion authority and never releases/recreates a later
// fence; storage must check its own subject fence again during erasure.
func (s *PrivacyExportWorkerStore) ConfirmInitialAnonymizedArchiveErasure(ctx context.Context, scope UserAnonymizeExportScope, expected identity.ExportErasureRequest) error {
	key := PrivacyExportWorkerJobKey{TenantID: expected.TenantID, UserID: expected.SubjectID, ExportID: expected.ExportID}
	if s == nil || s.pool == nil || ctx == nil || s.config.MaximumDuration <= 0 || expected.Validate() != nil || !validAnonymizedExportErasureScope(scope, key) {
		return invalidPrivacyWorkerInput()
	}
	if key.TenantID != scope.TenantID || key.UserID != scope.UserID || expected.Generation != 1 || expected.LegalHoldVersion != 1 {
		return identity.ConflictError{}
	}
	call, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return readFailure(call, err)
	}
	defer func() {
		if tx != nil {
			_ = rollbackPreparation(tx)
		}
	}()
	job, owner, err := s.readAnonymizedExportErasureJob(call, tx, scope, key)
	if err != nil {
		return err
	}
	observed, err := readAnonymizedExportErasureObject(call, tx, job, owner, expected.ObjectGeneration)
	if err != nil {
		return err
	}
	if !initialAnonymizedArchiveMatches(expected, observed) {
		return identity.ConflictError{}
	}
	var eligible bool
	if err := tx.QueryRow(call, confirmPrivacyExportInitialAnonymizeSQL, string(key.ExportID), strconv.FormatUint(expected.ObjectGeneration, 10),
		string(key.TenantID), string(key.UserID)).Scan(&eligible); err != nil {
		return readFailure(call, err)
	}
	rollbackErr := rollbackPreparation(tx)
	tx = nil
	if rollbackErr != nil || call.Err() != nil {
		return readFailure(call, rollbackErr)
	}
	if !eligible {
		return identity.ConflictError{}
	}
	return nil
}

func validAnonymizedExportErasureScope(scope UserAnonymizeExportScope, key PrivacyExportWorkerJobKey) bool {
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	_, tenantErr := identity.ParseSubjectID(string(scope.TenantID))
	_, userErr := identity.ParseSubjectID(string(scope.UserID))
	return validPrivacyWorkerJobKey(key) && err == nil && tenantErr == nil && userErr == nil && scope.Generation != 0
}

func (s *PrivacyExportWorkerStore) readAnonymizedExportErasureJob(ctx context.Context, tx pgx.Tx, scope UserAnonymizeExportScope, key PrivacyExportWorkerJobKey) (privacyWorkerJob, privacyPublicationIdentity, error) {
	var zero privacyWorkerJob
	owner, err := lockPrivacyExportOwner(ctx, tx, key)
	if err != nil {
		return zero, owner, err
	}
	cut, err := lockAnonymizedExportCut(ctx, tx, scope, owner)
	if err != nil {
		return zero, owner, err
	}
	job, err := readRetainedPrivacyExportJob(ctx, tx, s.config.EvidenceKeys, key)
	if err != nil {
		return zero, owner, err
	}
	if job.admission.Snapshot.PrivacyEpoch >= cut {
		return zero, owner, identity.ConflictError{}
	}
	if job.record.Generation > privacyExportCancellationGenerationLimit {
		return zero, owner, identity.UnavailableError{}
	}
	switch job.status {
	case identity.PrivacyExportCancelled, identity.PrivacyExportFailed, identity.PrivacyExportExpired:
		return job, owner, nil
	default:
		return zero, owner, identity.ConflictError{}
	}
}

func readAnonymizedExportErasureObject(ctx context.Context, tx pgx.Tx, job privacyWorkerJob, owner privacyPublicationIdentity, generation uint64) (scheduledExportErasure, error) {
	if generation == 0 || generation > job.record.Generation || generation > privacyExportCancellationGenerationLimit {
		return scheduledExportErasure{}, identity.ConflictError{}
	}
	key := job.record.Job
	var expectedClaim string
	if generation == job.record.Generation {
		expectedClaim = string(job.record.ClaimID)
	}
	row := tx.QueryRow(ctx, lockScheduledExportErasureSQL, string(key.ExportID), strconv.FormatUint(generation, 10), string(key.TenantID), string(key.UserID))
	observed, err := decodeScheduledExportErasureObject(row, key, job, expectedClaim, generation)
	if err != nil {
		return scheduledExportErasure{}, readPrivacyWorkerFailure(ctx, err)
	}
	if observed.result.State == identity.ExportErasureErased || observed.result.State == identity.ExportErasureOutcomeUnknown {
		if _, err := readExportErasureAttempt(ctx, tx, observed); err != nil {
			return scheduledExportErasure{}, err
		}
	}
	observed.owner, observed.jobStatus, observed.jobGeneration = owner, job.status, job.record.Generation
	return observed, nil
}

func initialAnonymizedArchiveMatches(expected identity.ExportErasureRequest, row scheduledExportErasure) bool {
	return sameExportErasureRequest(row.request, expected) && row.result.State == identity.ExportErasurePending &&
		!row.owner.hold && row.owner.holdVersion == "1"
}

// The user, cascade, job and exact object remain locked. The existing unique
// object/attempt keys bound both probes, without deriving expiry or issuing IO.
const confirmPrivacyExportInitialAnonymizeSQL = `SELECT EXISTS (
 SELECT 1 FROM identity.privacy_export_objects o
 WHERE o.export_id=$1 AND o.worker_generation=$2::numeric AND o.tenant_id=$3 AND o.user_id=$4
 AND o.erasure_requested_at<=clock_timestamp() AND o.erasure_deadline>clock_timestamp()
 AND NOT EXISTS (SELECT 1 FROM identity.privacy_export_erasure_attempts a
  WHERE a.export_id=o.export_id AND a.object_generation=o.worker_generation))`
