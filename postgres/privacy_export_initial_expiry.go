package postgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ConfirmInitialExpiredArchiveErasure checks whether the exact, already
// scheduled erasure of a published and expired archive can initialize its
// local subject fence. The primary must still be at the original unheld
// version with no recorded erasure attempt. This bounded read grants no
// deletion authority. The storage owner must initialize only an absent or
// matching version-1 fence under its own subject lock and must recheck that
// fence during erasure. It must never recreate a later released version.
func (s *PrivacyExportWorkerStore) ConfirmInitialExpiredArchiveErasure(ctx context.Context, expected identity.ExportErasureRequest) error {
	if s == nil || s.pool == nil || ctx == nil || expected.Validate() != nil {
		return invalidPrivacyWorkerInput()
	}
	if expected.Reason != identity.ExportErasureLifetimeExpired || expected.Custody != identity.ExportErasureSealedArchive ||
		expected.Generation != 1 || expected.LegalHoldVersion != 1 {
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
	key := PrivacyExportWorkerJobKey{TenantID: expected.TenantID, UserID: expected.SubjectID, ExportID: expected.ExportID}
	observed, err := s.readScheduledExportErasure(call, tx, key, expected.ObjectGeneration)
	if err != nil {
		return err
	}
	if !initialExpiredArchiveMatches(expected, observed) {
		return identity.ConflictError{}
	}
	var eligible bool
	if err := tx.QueryRow(call, confirmPrivacyExportInitialExpirySQL, string(key.ExportID), strconv.FormatUint(expected.ObjectGeneration, 10),
		string(key.TenantID), string(key.UserID), observed.manifestExpiry).Scan(&eligible); err != nil {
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

func initialExpiredArchiveMatches(expected identity.ExportErasureRequest, row scheduledExportErasure) bool {
	return sameExportErasureRequest(row.request, expected) && row.result.State == identity.ExportErasurePending &&
		row.jobStatus == identity.PrivacyExportExpired && row.jobGeneration == expected.ObjectGeneration &&
		!row.owner.hold && row.owner.holdVersion == "1" && !row.manifestExpiry.IsZero()
}

// The existing subject, job and object locks still protect the original
// decision rows. Require genuine prior publication and original manifest
// expiry, with neither an already-issued attempt nor an expired send window.
const confirmPrivacyExportInitialExpirySQL = `SELECT EXISTS (
 SELECT 1 FROM identity.privacy_export_objects o
 WHERE o.export_id=$1 AND o.worker_generation=$2::numeric AND o.tenant_id=$3 AND o.user_id=$4
 AND o.published_at>=o.sealed_at AND o.published_at<$5::timestamptz
 AND o.erasure_requested_at>=$5::timestamptz AND o.erasure_requested_at<=clock_timestamp()
 AND o.erasure_deadline>clock_timestamp()
 AND NOT EXISTS (SELECT 1 FROM identity.privacy_export_erasure_attempts a
  WHERE a.export_id=o.export_id AND a.object_generation=o.worker_generation))`
