package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type privacyWorkerJob struct {
	status      identity.PrivacyExportStatus
	record      PrivacyExportWorkerLeaseRecord
	admission   identity.PrivacyExportRequestReceipt
	evidenceKey identity.PrivacyExportEvidenceKey
}

func (s *PrivacyExportWorkerStore) readWorkerJob(ctx context.Context, tx pgx.Tx, key PrivacyExportWorkerJobKey) (privacyWorkerJob, error) {
	var zero privacyWorkerJob
	// Admission and destructive operations also lock the user first; the
	// worker holds it across the subsequent job/journal read and lease write.
	var userStatus, disposition, userVersion, authorityVersion, epoch string
	if err := tx.QueryRow(ctx, lockPrivacyWorkerUserSQL, string(key.TenantID), string(key.UserID)).Scan(&userStatus, &disposition, &userVersion, &authorityVersion, &epoch); err != nil {
		return zero, readPrivacyWorkerFailure(ctx, err)
	}
	if userStatus != string(identity.StatusActive) || disposition != "idle" {
		return zero, identity.ForbiddenError{}
	}

	var job privacyWorkerJob
	var command string
	var privacyEpoch string
	var digest, receiptWire []byte
	var claim, generation *string
	var leaseUntil, deadline *time.Time
	row := tx.QueryRow(ctx, lockPrivacyWorkerJobSQL, string(key.TenantID), string(key.UserID), string(key.ExportID))
	if err := row.Scan(&command, &privacyEpoch, &job.status, &digest, &receiptWire, &claim, &generation, &leaseUntil, &deadline); err != nil {
		return zero, readPrivacyWorkerFailure(ctx, err)
	}
	if job.status != identity.PrivacyExportQueued && job.status != identity.PrivacyExportRunning || epoch != privacyEpoch {
		return zero, identity.ForbiddenError{}
	}
	job.record.Job = key
	if job.status == identity.PrivacyExportRunning {
		if claim == nil || generation == nil || leaseUntil == nil || deadline == nil {
			return zero, identity.UnavailableError{}
		}
		generationValue, err := strconv.ParseUint(*generation, 10, 64)
		if err != nil || generationValue == 0 || !postgresExactTime(*leaseUntil) || !postgresExactTime(*deadline) || leaseUntil.After(*deadline) {
			return zero, identity.UnavailableError{}
		}
		if _, err := identity.ParseCommandID(*claim); err != nil {
			return zero, identity.UnavailableError{}
		}
		job.record.ClaimID = PrivacyExportWorkerClaimID(*claim)
		job.record.Generation = generationValue
		job.record.LeaseUntil, job.record.Deadline = leaseUntil.UTC(), deadline.UTC()
	} else if claim != nil || generation != nil || leaseUntil != nil || deadline != nil {
		return zero, identity.UnavailableError{}
	}

	receipt, err := readCommittedPrivacyWorkerReceipt(ctx, tx, key, command)
	if err != nil {
		return zero, err
	}
	if receipt.Snapshot.ExportID != key.ExportID || epoch != strconv.FormatUint(receipt.Snapshot.PrivacyEpoch, 10) ||
		userVersion != strconv.FormatUint(receipt.Snapshot.IdentityVersion, 10) || authorityVersion != strconv.FormatUint(receipt.ExpectedAuthorityVersion, 10) {
		return zero, identity.ForbiddenError{}
	}
	return s.authenticatePrivacyWorkerAdmission(job, receipt, receiptWire, digest)
}

func (s *PrivacyExportWorkerStore) authenticatePrivacyWorkerAdmission(job privacyWorkerJob, receipt identity.PrivacyExportRequestReceipt, receiptWire, digest []byte) (privacyWorkerJob, error) {
	return authenticatePrivacyWorkerAdmission(s.config.EvidenceKeys, job, receipt, receiptWire, digest)
}

func authenticatePrivacyWorkerAdmission(keys []identity.PrivacyExportEvidenceKey, job privacyWorkerJob, receipt identity.PrivacyExportRequestReceipt, receiptWire, digest []byte) (privacyWorkerJob, error) {
	var zero privacyWorkerJob
	encoded, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(receiptWire, encoded) || !bytes.Equal(digest, receipt.Snapshot.Digest[:]) {
		return zero, identity.UnavailableError{}
	}
	for _, key := range keys {
		snapshot, err := key.VerifySnapshotV1(receipt.Snapshot)
		if err == nil {
			job.record.Snapshot = snapshot
			job.record.MaximumBytes = receipt.MaximumBytes
			job.record.ArtifactTTL = receipt.ArtifactTTL
			job.admission, job.evidenceKey = receipt, key
			return job, nil
		}
	}
	return zero, identity.UnavailableError{}
}

// Storage staging alone grants no worker authority. Bind job state to the exact
// original protected command's terminal primary journal before claiming it.
func readCommittedPrivacyWorkerReceipt(ctx context.Context, tx pgx.Tx, job PrivacyExportWorkerJobKey, command string) (identity.PrivacyExportRequestReceipt, error) {
	var zero identity.PrivacyExportRequestReceipt
	id, err := identity.ParseCommandID(command)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	query := identity.RecoveryQuery{
		CommandID: id, TenantID: job.TenantID, UserID: job.UserID, ActorID: identity.ActorID(job.UserID),
		ActorKind: authorization.SubjectUser, OperationID: privacyExportRequestOperation,
	}
	observed, readErr := readRecoveryObservation(ctx, tx, raw)
	result, err := commandReceipt(query, observed, readErr)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.PrivacyExport == nil {
		return zero, identity.UnavailableError{}
	}
	return *result.PrivacyExport, nil
}

func readPrivacyWorkerFailure(ctx context.Context, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ForbiddenError{}
	}
	return readFailure(ctx, err)
}

const lockPrivacyWorkerUserSQL = `SELECT status,privacy_disposition,version::text,authority_version::text,privacy_epoch::text
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`

// Match the globally unique export first, filtering by the exact scope before
// locking. A tenant/user index prefix alone can scan a long export history on
// a missing ID; the row comparison stays a scope filter on the point lookup.
const lockPrivacyWorkerJobSQL = `SELECT command_id,privacy_epoch::text,status,snapshot_digest,receipt,
 worker_claim_id,worker_generation::text,worker_lease_until,worker_deadline
 FROM identity.privacy_export_jobs WHERE export_id=$3
 AND (tenant_id::text,user_id::text) IS NOT DISTINCT FROM ($1::text,$2::text) FOR UPDATE`
