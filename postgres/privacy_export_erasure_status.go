package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type scheduledExportErasure struct {
	request        identity.ExportErasureRequest
	result         identity.ExportErasureResult
	objectID       PrivacyExportWorkerObjectID
	owner          privacyPublicationIdentity
	jobStatus      identity.PrivacyExportStatus
	jobGeneration  uint64
	manifestExpiry time.Time
}

// ReadScheduledExportErasure returns the exact retained request and status of
// one already denied sealed object. This is a private worker API, not an
// authenticated export-status endpoint. No object locator or deletion
// authority leaves the bounded primary read.
func (s *PrivacyExportWorkerStore) ReadScheduledExportErasure(ctx context.Context, key PrivacyExportWorkerJobKey, objectGeneration uint64) (identity.ExportErasureRequest, identity.ExportErasureResult, error) {
	if s == nil || s.pool == nil || ctx == nil || s.config.MaximumDuration <= 0 {
		return identity.ExportErasureRequest{}, identity.ExportErasureResult{}, invalidPrivacyWorkerInput()
	}
	call, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return identity.ExportErasureRequest{}, identity.ExportErasureResult{}, readFailure(call, err)
	}
	defer func() {
		if tx != nil {
			_ = rollbackPreparation(tx)
		}
	}()
	observed, err := s.readScheduledExportErasure(call, tx, key, objectGeneration)
	if err == nil && (observed.result.State == identity.ExportErasureErased || observed.result.State == identity.ExportErasureOutcomeUnknown) {
		_, err = readExportErasureAttempt(call, tx, observed)
	}
	rollbackErr := rollbackPreparation(tx)
	tx = nil
	if err != nil {
		return identity.ExportErasureRequest{}, identity.ExportErasureResult{}, err
	}
	if rollbackErr != nil || call.Err() != nil {
		return identity.ExportErasureRequest{}, identity.ExportErasureResult{}, readFailure(call, rollbackErr)
	}
	return observed.request, observed.result, nil
}

// ExportErasureStatus returns the persisted result for the complete original
// erasure request. Missing or changed generations and evidence fail closed.
// Status does not contact storage or authorize another deletion attempt.
func (s *PrivacyExportWorkerStore) ExportErasureStatus(ctx context.Context, expected identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	if err := expected.Validate(); err != nil {
		return identity.ExportErasureResult{}, err
	}
	key := PrivacyExportWorkerJobKey{TenantID: expected.TenantID, UserID: expected.SubjectID, ExportID: expected.ExportID}
	original, result, err := s.ReadScheduledExportErasure(ctx, key, expected.ObjectGeneration)
	if err != nil {
		return identity.ExportErasureResult{}, err
	}
	if !sameExportErasureRequest(original, expected) {
		return identity.ExportErasureResult{}, identity.ForbiddenError{}
	}
	return result, nil
}

func sameExportErasureRequest(original, expected identity.ExportErasureRequest) bool {
	if !original.Deadline.Equal(expected.Deadline) || !original.ReservedAt.Equal(expected.ReservedAt) {
		return false
	}
	expected.Deadline = original.Deadline
	expected.ReservedAt = original.ReservedAt
	return original == expected
}

// readScheduledExportErasure reads only an already denied object. The caller
// owns the transaction and keeps the existing user → job → object lock order.
// A stale privacy epoch is expected; authenticate the original job, not today's
// identity version. Storage still requires a different, current effect fence.
func (s *PrivacyExportWorkerStore) readScheduledExportErasure(ctx context.Context, tx pgx.Tx, key PrivacyExportWorkerJobKey, objectGeneration uint64) (scheduledExportErasure, error) {
	var zero scheduledExportErasure
	_, tenantErr := identity.ParseSubjectID(string(key.TenantID))
	_, subjectErr := identity.ParseSubjectID(string(key.UserID))
	_, exportErr := identity.ParsePrivacyExportJobID(string(key.ExportID))
	if objectGeneration == 0 || objectGeneration > privacyExportCancellationGenerationLimit || tenantErr != nil || subjectErr != nil || exportErr != nil {
		return zero, invalidPrivacyWorkerInput()
	}
	tenant, subject, export := string(key.TenantID), string(key.UserID), string(key.ExportID)
	var owner privacyPublicationIdentity
	if err := tx.QueryRow(ctx, lockPrivacyPublicationUserSQL, tenant, subject).Scan(
		&owner.status, &owner.disposition, &owner.version, &owner.authority, &owner.epoch, &owner.hold, &owner.holdVersion); err != nil {
		return zero, readPrivacyWorkerFailure(ctx, err)
	}
	var job privacyWorkerJob
	var command, epoch string
	var digest, receiptWire []byte
	var claim, generation *string
	var leaseUntil, deadline *time.Time
	if err := tx.QueryRow(ctx, lockPrivacyWorkerJobSQL, tenant, subject, export).Scan(
		&command, &epoch, &job.status, &digest, &receiptWire, &claim, &generation, &leaseUntil, &deadline); err != nil {
		return zero, readPrivacyWorkerFailure(ctx, err)
	}
	version := strconv.FormatUint(objectGeneration, 10)
	if claim == nil || generation == nil || leaseUntil == nil || deadline == nil {
		return zero, identity.ForbiddenError{}
	}
	switch job.status {
	case identity.PrivacyExportCancelled, identity.PrivacyExportFailed, identity.PrivacyExportExpired,
		identity.PrivacyExportRunning, identity.PrivacyExportReady:
	default:
		return zero, identity.ForbiddenError{}
	}
	jobRemainsLive := job.status == identity.PrivacyExportRunning || job.status == identity.PrivacyExportReady
	currentGeneration, err := strconv.ParseUint(*generation, 10, 64)
	if err != nil || currentGeneration == 0 || currentGeneration > privacyExportCancellationGenerationLimit {
		return zero, identity.UnavailableError{}
	}
	if objectGeneration > currentGeneration || (jobRemainsLive && objectGeneration == currentGeneration) {
		return zero, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(*claim); err != nil || !postgresExactTime(*leaseUntil) || !postgresExactTime(*deadline) || leaseUntil.After(*deadline) {
		return zero, identity.UnavailableError{}
	}
	admission, err := readCommittedPrivacyWorkerReceipt(ctx, tx, key, command)
	if err != nil {
		return zero, err
	}
	if admission.Snapshot.ExportID != key.ExportID || epoch != strconv.FormatUint(admission.Snapshot.PrivacyEpoch, 10) {
		return zero, identity.UnavailableError{}
	}
	job, err = s.authenticatePrivacyWorkerAdmission(job, admission, receiptWire, digest)
	if err != nil {
		return zero, err
	}
	row := tx.QueryRow(ctx, lockScheduledExportErasureSQL, export, version, tenant, subject)
	// An older generation retains its own claim; comparing it to the newer
	// job claim would discard correctly scheduled historical custody.
	var expectedClaim string
	if objectGeneration == currentGeneration {
		expectedClaim = *claim
	}
	observed, err := decodeScheduledExportErasureObject(row, key, job, expectedClaim, objectGeneration)
	if err != nil {
		if _, ok := err.(identity.ForbiddenError); ok {
			return zero, err
		}
		return zero, readPrivacyWorkerFailure(ctx, err)
	}
	// PublishObject can deny an older sealed object without ending its successor.
	// With a live job, only that exact historical denial can enter erasure.
	if jobRemainsLive && (observed.request.Reason != identity.ExportErasureLosingGeneration ||
		observed.request.Custody != identity.ExportErasureSealedArchive) {
		return zero, identity.ForbiddenError{}
	}
	observed.owner = owner
	observed.jobStatus, observed.jobGeneration = job.status, currentGeneration
	return observed, nil
}

func decodeScheduledExportErasureObject(row pgx.Row, key PrivacyExportWorkerJobKey, job privacyWorkerJob, expectedClaim string, objectGeneration uint64) (scheduledExportErasure, error) {
	var zero scheduledExportErasure
	var objectID, claim, epoch, state string
	var referenceDigest, snapshotDigest, manifestWire, manifestDigest, ciphertextDigest []byte
	var ciphertextBytes *int64
	var reservedAt time.Time
	var sealedAt, requestedAt, deadline *time.Time
	var operation, generation, reason, holdVersion *string
	if err := row.Scan(&objectID, &referenceDigest, &snapshotDigest, &epoch, &claim, &state, &reservedAt, &manifestWire, &manifestDigest,
		&ciphertextBytes, &ciphertextDigest, &sealedAt, &operation, &generation, &reason, &requestedAt, &deadline, &holdVersion); err != nil {
		return zero, err
	}
	outcome, ok := exportErasureObjectState(state)
	if !ok || operation == nil || generation == nil || reason == nil || requestedAt == nil || deadline == nil || holdVersion == nil {
		return zero, identity.ForbiddenError{}
	}
	objectRef := sha256.Sum256([]byte(objectID))
	snapshot := job.admission.Snapshot
	_, idErr := identity.ParseCommandID(objectID)
	claimID, claimErr := identity.ParseCommandID(claim)
	if idErr != nil || claimErr != nil || expectedClaim != "" && claim != expectedClaim ||
		!bytes.Equal(referenceDigest, objectRef[:]) || !bytes.Equal(snapshotDigest, snapshot.Digest[:]) ||
		epoch != strconv.FormatUint(snapshot.PrivacyEpoch, 10) || !postgresExactTime(reservedAt) || reservedAt.UnixMicro() < snapshot.RequestedAtMicroseconds ||
		!postgresExactTime(*requestedAt) || requestedAt.Before(reservedAt) || !postgresExactTime(*deadline) || !deadline.After(*requestedAt) {
		return zero, identity.UnavailableError{}
	}
	custody := identity.ExportErasureStagingReservation
	var retainedManifest [32]byte
	var manifestExpiry time.Time
	if sealedAt != nil {
		if requestedAt.Before(*sealedAt) {
			return zero, identity.UnavailableError{}
		}
		verified, err := readRetainedPrivacyExportSeal(job, objectRef, reservedAt, *sealedAt, manifestWire, manifestDigest, ciphertextBytes, ciphertextDigest)
		if err != nil {
			return zero, err
		}
		custody, retainedManifest = identity.ExportErasureSealedArchive, verified.Digest
		manifestExpiry = time.UnixMicro(verified.ExpiresAtMicroseconds).UTC()
	} else if manifestWire != nil || manifestDigest != nil || ciphertextBytes != nil || ciphertextDigest != nil {
		return zero, identity.UnavailableError{}
	}
	eraseGeneration, genErr := strconv.ParseUint(*generation, 10, 64)
	hold, holdErr := strconv.ParseUint(*holdVersion, 10, 64)
	request := identity.ExportErasureRequest{Version: 1, TenantID: key.TenantID, SubjectID: key.UserID, ExportID: key.ExportID,
		ObjectGeneration: objectGeneration, PrivacyEpoch: snapshot.PrivacyEpoch, Custody: custody, SnapshotDigest: snapshot.Digest,
		ReservationClaimID: claimID, ReservedAt: reservedAt.UTC(), ManifestDigest: retainedManifest, ObjectReferenceDigest: objectRef,
		OperationID: identity.CommandID(*operation), Generation: eraseGeneration, Reason: identity.ExportErasureReason(*reason), Deadline: deadline.UTC(), LegalHoldVersion: hold}
	if genErr != nil || holdErr != nil || request.Validate() != nil {
		return zero, identity.UnavailableError{}
	}
	result := identity.ExportErasureResult{OperationID: request.OperationID, Generation: request.Generation, State: outcome}
	return scheduledExportErasure{request: request, result: result, objectID: PrivacyExportWorkerObjectID(objectID), manifestExpiry: manifestExpiry}, nil
}

func exportErasureObjectState(state string) (identity.ExportErasureState, bool) {
	switch state {
	case "erasure-pending":
		return identity.ExportErasurePending, true
	case "erasure-outcome-unknown":
		return identity.ExportErasureOutcomeUnknown, true
	case "erased":
		return identity.ExportErasureErased, true
	case "retained-encrypted-under-hold":
		return identity.ExportErasureRetainedUnderHold, true
	default:
		return "", false
	}
}
