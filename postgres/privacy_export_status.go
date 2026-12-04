package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ReadPrivacyExportStatus observes the exact retained job and its current
// object incarnation. The trusted caller owns current user authorization; the
// scoped database key is not a credential. The read authenticates the original
// admission and any seal, while leaving locks, rows, storage and deadlines
// unchanged. Earlier generations retain their own erasure reconciliation.
func (s *PrivacyExportWorkerStore) ReadPrivacyExportStatus(ctx context.Context, key PrivacyExportWorkerJobKey) (identity.PrivacyExportStatusResult, error) {
	var zero identity.PrivacyExportStatusResult
	if s == nil || s.pool == nil || ctx == nil || !validPrivacyWorkerJobKey(key) {
		return zero, invalidPrivacyWorkerInput()
	}
	call, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readFailure(call, err)
	}
	defer func() {
		if tx != nil {
			_ = rollbackPreparation(tx)
		}
	}()
	result, err := s.readPrivacyExportStatus(call, tx, key)
	rollbackErr := rollbackPreparation(tx)
	tx = nil
	if err != nil {
		return zero, err
	}
	if rollbackErr != nil || call.Err() != nil {
		return zero, readFailure(call, rollbackErr)
	}
	return result, nil
}

func validPrivacyWorkerJobKey(key PrivacyExportWorkerJobKey) bool {
	_, tenantErr := identity.ParseSubjectID(string(key.TenantID))
	_, userErr := identity.ParseSubjectID(string(key.UserID))
	_, exportErr := identity.ParsePrivacyExportJobID(string(key.ExportID))
	return tenantErr == nil && userErr == nil && exportErr == nil
}

func (s *PrivacyExportWorkerStore) readPrivacyExportStatus(ctx context.Context, tx pgx.Tx, key PrivacyExportWorkerJobKey) (identity.PrivacyExportStatusResult, error) {
	var zero identity.PrivacyExportStatusResult
	// Use the worker's existing user-then-job lock order. Current user versions
	// may differ after lawful denial; they do not replace the original receipt.
	if _, err := lockPrivacyExportOwner(ctx, tx, key); err != nil {
		return zero, err
	}
	job, err := readRetainedPrivacyExportJob(ctx, tx, s.config.EvidenceKeys, key)
	if err != nil {
		return zero, err
	}
	result := identity.PrivacyExportStatusResult{
		ExportID: key.ExportID, Version: max(1, job.record.Generation), Status: job.status,
		Contributors: []identity.ContributorReceipt{}, ErasureStatus: identity.PrivacyExportErasureNotRequired,
	}
	if job.record.Generation > 0 {
		if err := readPrivacyExportStatusObject(ctx, tx, job, job.record.Generation, &result); err != nil {
			return zero, err
		}
	}
	if result.Validate() != nil {
		return zero, identity.UnavailableError{}
	}
	return result, nil
}

func lockPrivacyExportOwner(ctx context.Context, tx pgx.Tx, key PrivacyExportWorkerJobKey) (privacyPublicationIdentity, error) {
	var current privacyPublicationIdentity
	if err := tx.QueryRow(ctx, lockPrivacyPublicationUserSQL, string(key.TenantID), string(key.UserID)).Scan(
		&current.status, &current.disposition, &current.version, &current.authority, &current.epoch, &current.hold, &current.holdVersion,
	); err != nil {
		return privacyPublicationIdentity{}, readPrivacyWorkerFailure(ctx, err)
	}
	return current, nil
}

func readRetainedPrivacyExportJob(ctx context.Context, tx pgx.Tx, keys []identity.PrivacyExportEvidenceKey, key PrivacyExportWorkerJobKey) (privacyWorkerJob, error) {
	var zero privacyWorkerJob
	tenant, subject, export := string(key.TenantID), string(key.UserID), string(key.ExportID)
	var job privacyWorkerJob
	var command, epoch string
	var snapshotDigest, receiptWire []byte
	var claim, generation *string
	var leaseUntil, deadline *time.Time
	if err := tx.QueryRow(ctx, lockPrivacyWorkerJobSQL, tenant, subject, export).Scan(
		&command, &epoch, &job.status, &snapshotDigest, &receiptWire, &claim, &generation, &leaseUntil, &deadline,
	); err != nil {
		return zero, readPrivacyWorkerFailure(ctx, err)
	}
	job.record.Job = key
	if generation != nil {
		value, err := strconv.ParseUint(*generation, 10, 64)
		if err != nil || value == 0 || claim == nil || leaseUntil == nil || deadline == nil ||
			!postgresExactTime(*leaseUntil) || !postgresExactTime(*deadline) || leaseUntil.After(*deadline) || job.status == identity.PrivacyExportQueued {
			return zero, identity.UnavailableError{}
		}
		if _, err := identity.ParseCommandID(*claim); err != nil {
			return zero, identity.UnavailableError{}
		}
		job.record.ClaimID, job.record.Generation = PrivacyExportWorkerClaimID(*claim), value
		job.record.LeaseUntil, job.record.Deadline = leaseUntil.UTC(), deadline.UTC()
	} else if claim != nil || leaseUntil != nil || deadline != nil || job.status == identity.PrivacyExportRunning || job.status == identity.PrivacyExportReady {
		return zero, identity.UnavailableError{}
	}
	admission, err := readCommittedPrivacyWorkerReceipt(ctx, tx, key, command)
	if err != nil {
		return zero, err
	}
	if admission.Snapshot.ExportID != key.ExportID || epoch != strconv.FormatUint(admission.Snapshot.PrivacyEpoch, 10) {
		return zero, identity.UnavailableError{}
	}
	return authenticatePrivacyWorkerAdmission(keys, job, admission, receiptWire, snapshotDigest)
}

func readPrivacyExportStatusObject(ctx context.Context, tx pgx.Tx, job privacyWorkerJob, objectGeneration uint64, result *identity.PrivacyExportStatusResult) error {
	var id, claim, epoch, state string
	var objectDigest, snapshotDigest, manifestWire, manifestDigest, ciphertextDigest []byte
	var ciphertextBytes *int64
	var reservedAt time.Time
	var sealedAt, requestedAt, deadline *time.Time
	var operation, generation, reason, holdVersion *string
	key, workerGeneration := job.record.Job, strconv.FormatUint(objectGeneration, 10)
	row := tx.QueryRow(ctx, lockScheduledExportErasureSQL, string(key.ExportID), workerGeneration, string(key.TenantID), string(key.UserID))
	if err := row.Scan(&id, &objectDigest, &snapshotDigest, &epoch, &claim, &state, &reservedAt, &manifestWire, &manifestDigest,
		&ciphertextBytes, &ciphertextDigest, &sealedAt, &operation, &generation, &reason, &requestedAt, &deadline, &holdVersion); err != nil {
		if errors.Is(err, pgx.ErrNoRows) && job.status != identity.PrivacyExportReady {
			return nil
		}
		return readFailure(ctx, err)
	}
	snapshot := job.admission.Snapshot
	referenceDigest := sha256.Sum256([]byte(id))
	claimID, claimErr := identity.ParseCommandID(claim)
	if _, err := identity.ParseCommandID(id); err != nil || !bytes.Equal(referenceDigest[:], objectDigest) || claimErr != nil ||
		(objectGeneration == job.record.Generation && claim != string(job.record.ClaimID)) ||
		epoch != strconv.FormatUint(snapshot.PrivacyEpoch, 10) || !bytes.Equal(snapshotDigest, snapshot.Digest[:]) ||
		!postgresExactTime(reservedAt) || reservedAt.UnixMicro() < snapshot.RequestedAtMicroseconds {
		return identity.UnavailableError{}
	}
	result.ObjectState = state
	var sealedDigest [32]byte
	if sealedAt != nil {
		manifest, err := readRetainedPrivacyExportSeal(job, referenceDigest, reservedAt, *sealedAt, manifestWire, manifestDigest, ciphertextBytes, ciphertextDigest)
		if err != nil || state == "staging" {
			return identity.UnavailableError{}
		}
		sealedDigest = manifest.Digest
		result.ExpiresAt = time.UnixMicro(manifest.ExpiresAtMicroseconds).UTC()
		result.Contributors = projectPrivacyExportContributorReceipts(manifest.Fragments)
	} else if len(manifestWire) != 0 || len(manifestDigest) != 0 || len(ciphertextDigest) != 0 || ciphertextBytes != nil || state == "sealed" || state == "published" {
		return identity.UnavailableError{}
	}
	if state == "staging" || state == "sealed" || state == "published" {
		if operation != nil || generation != nil || reason != nil || requestedAt != nil || deadline != nil || holdVersion != nil {
			return identity.UnavailableError{}
		}
		return nil
	}
	if operation == nil || generation == nil || reason == nil || *reason == "" || requestedAt == nil || deadline == nil || holdVersion == nil ||
		!postgresExactTime(*requestedAt) || requestedAt.Before(reservedAt) || (sealedAt != nil && requestedAt.Before(*sealedAt)) ||
		!postgresExactTime(*deadline) || !deadline.After(*requestedAt) {
		return identity.UnavailableError{}
	}
	operationID, opErr := identity.ParseCommandID(*operation)
	eraseGeneration, genErr := strconv.ParseUint(*generation, 10, 64)
	hold, holdErr := strconv.ParseUint(*holdVersion, 10, 64)
	if opErr != nil || genErr != nil || eraseGeneration == 0 || holdErr != nil || hold == 0 {
		return identity.UnavailableError{}
	}
	result.ErasureStatus = identity.PrivacyExportErasureStatus(state)
	reconcile := result.ErasureStatus == identity.PrivacyExportErasurePending || result.ErasureStatus == identity.PrivacyExportErasureOutcomeUnknown
	if result.ErasureStatus == identity.PrivacyExportErasureErased || result.ErasureStatus == identity.PrivacyExportErasureOutcomeUnknown {
		if _, err := readPrivacyErasureAttemptEvidence(ctx, tx, privacyErasureAttemptFence{
			operation: operationID, export: key.ExportID, objectGeneration: objectGeneration, generation: eraseGeneration, hold: hold,
			manifestDigest: sealedDigest, referenceDigest: referenceDigest, deadline: *deadline,
			claim: claimID, reservedAt: reservedAt, snapshotDigest: snapshot.Digest, privacyEpoch: snapshot.PrivacyEpoch,
		}, result.ErasureStatus == identity.PrivacyExportErasureErased); err != nil {
			return err
		}
	}
	result.ErasureOperation = &identity.PrivacyExportErasureOperation{OperationID: operationID, Generation: eraseGeneration, ReconciliationRequired: reconcile}
	return nil
}

func readRetainedPrivacyExportSeal(job privacyWorkerJob, referenceDigest [32]byte, reservedAt, sealedAt time.Time, manifestWire, manifestDigest []byte, ciphertextBytes *int64, ciphertextDigest []byte) (identity.PrivacyExportSealedManifestRecordV1, error) {
	var zero identity.PrivacyExportSealedManifestRecordV1
	var manifest identity.PrivacyExportSealedManifestRecordV1
	if len(manifestWire) == 0 || len(manifestWire) > 65536 || json.Unmarshal(manifestWire, &manifest) != nil ||
		!bytes.Equal(manifestDigest, manifest.Digest[:]) || ciphertextBytes == nil || *ciphertextBytes < 1 || len(ciphertextDigest) != 32 ||
		!postgresExactTime(sealedAt) || sealedAt.Before(reservedAt) || sealedAt.UnixMicro() < manifest.CreatedAtMicroseconds ||
		sealedAt.UnixMicro() >= manifest.ExpiresAtMicroseconds {
		return zero, identity.UnavailableError{}
	}
	wire, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(wire, manifestWire) {
		return zero, identity.UnavailableError{}
	}
	reservation := PrivacyExportWorkerObjectReservationRecord{ObjectReferenceDigest: referenceDigest, ReservedAt: reservedAt}
	ciphertext := PrivacyExportWorkerCiphertextReceipt{ByteLength: uint64(*ciphertextBytes), Digest: [32]byte(ciphertextDigest)}
	verified, err := authenticatePrivacyWorkerSeal(job, reservation, manifest, ciphertext)
	if err != nil || !verified.Valid() {
		return zero, identity.UnavailableError{}
	}
	return manifest, nil
}

func projectPrivacyExportContributorReceipts(fragments []identity.PrivacyExportFragmentV1) []identity.ContributorReceipt {
	result := make([]identity.ContributorReceipt, 0, len(fragments))
	for _, fragment := range fragments {
		item := identity.ContributorReceipt{Owner: fragment.ContributorID, Digest: fragment.ContentDigest, Status: identity.ContributorCompleted}
		if fragment.Classification == identity.PrivacyExportFragmentNotApplicable {
			item.Status, item.OmissionReason = identity.ContributorOmitted, string(identity.PrivacyExportFragmentNotApplicable)
		}
		result = append(result, item)
	}
	return result
}

const lockScheduledExportErasureSQL = `SELECT object_id,object_ref_digest,snapshot_digest,privacy_epoch::text,claim_id,status,
 created_at,manifest_record,manifest_digest,ciphertext_bytes,ciphertext_digest,sealed_at,
 erasure_operation_id,erasure_generation::text,erasure_reason,erasure_requested_at,erasure_deadline,erasure_legal_hold_version::text
 FROM identity.privacy_export_objects WHERE export_id=$1 AND worker_generation=$2::numeric
 AND tenant_id=$3 AND user_id=$4 FOR UPDATE`
