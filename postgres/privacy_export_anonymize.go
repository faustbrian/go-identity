package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ErrAnonymizedExportBatchOutcomeUnknown means the primary did not acknowledge
// the commit. The worker must retry the same scope and cursor to recover
// durable scheduling, rather than advancing its cursor on this error.
var ErrAnonymizedExportBatchOutcomeUnknown = errors.New("identity/postgres: anonymized export batch outcome unknown")

// UserAnonymizeExportScope identifies an exact pending anonymization admitted
// by the native coordinator. Possession is not authorization; supply scope
// only from a trusted lifecycle dispatcher, not a public request.
type UserAnonymizeExportScope struct {
	TenantID   identity.TenantID
	UserID     identity.UserID
	CascadeID  identity.CascadeID
	Generation uint64
}

// Format keeps pseudonymous subject and operation IDs out of diagnostics.
func (UserAnonymizeExportScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeExportScope(redacted)"))
}

// UserAnonymizeExportJob describes durable scheduling for one older export.
// Cleanup is the existing per-export summary, not proof that all of its
// object generations are erased, a consumer acknowledgement, or a terminal
// anonymization outcome.
type UserAnonymizeExportJob struct {
	ExportID     identity.PrivacyExportJobID
	PrivacyEpoch uint64
	Cleanup      identity.PrivacyExportCancelResult
}

// UserAnonymizeExportBatch returns jobs in ascending privacy-epoch order.
// More reports another page of eligible jobs, not pending external erasure.
// Results are worker data and must not be used as public status.
type UserAnonymizeExportBatch struct {
	Jobs []UserAnonymizeExportJob
	More bool
}

// ScheduleAnonymizedExportBatch uses an exact pending native cascade to
// cancel older jobs and schedule original objects for erasure or retention
// under the current primary hold. Callers must select the worker's privacy
// export and anonymization migrations. Limit is 1 through 8. Start with
// afterPrivacyEpoch zero, then pass the last returned epoch. A cursor only
// traverses jobs; even the final page does not certify cleanup or closure.
// The worker may retry the same page; existing erasure operations keep their
// IDs and deadlines. The operation never releases holds or contacts storage.
func (s *PrivacyExportWorkerStore) ScheduleAnonymizedExportBatch(ctx context.Context, scope UserAnonymizeExportScope, afterPrivacyEpoch uint64, limit int) (UserAnonymizeExportBatch, error) {
	var zero UserAnonymizeExportBatch
	_, tenantErr := identity.ParseSubjectID(string(scope.TenantID))
	_, userErr := identity.ParseSubjectID(string(scope.UserID))
	_, cascadeErr := identity.ParseCascadeID(string(scope.CascadeID))
	if s == nil || s.pool == nil || ctx == nil || tenantErr != nil || userErr != nil || cascadeErr != nil || scope.Generation == 0 || limit < 1 || limit > 8 {
		return zero, identity.InvalidInputError{Field: "user_anonymize_export_batch"}
	}
	call, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readFailure(call, err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	ownerKey := PrivacyExportWorkerJobKey{TenantID: scope.TenantID, UserID: scope.UserID}
	owner, err := lockPrivacyExportOwner(call, tx, ownerKey)
	if err != nil {
		return zero, err
	}
	cut, err := lockAnonymizedExportCut(call, tx, scope, owner)
	if err != nil {
		return zero, err
	}
	jobs, err := readAnonymizedExportPage(call, tx, scope, afterPrivacyEpoch, cut, limit+1)
	if err != nil {
		return zero, err
	}
	more := len(jobs) > limit
	if more {
		jobs = jobs[:limit:limit]
	}
	for i := range jobs {
		key := ownerKey
		key.ExportID = jobs[i].ExportID
		job, err := readRetainedPrivacyExportJob(call, tx, s.config.EvidenceKeys, key)
		if err != nil {
			return zero, err
		}
		if job.admission.Snapshot.PrivacyEpoch != jobs[i].PrivacyEpoch {
			return zero, identity.UnavailableError{}
		}
		jobs[i].Cleanup, err = cancelLockedPrivacyExport(call, tx, job, owner)
		if err != nil {
			return zero, err
		}
	}
	if err := call.Err(); err != nil {
		return zero, readFailure(call, err)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrAnonymizedExportBatchOutcomeUnknown
	}
	return UserAnonymizeExportBatch{Jobs: jobs, More: more}, nil
}

const lockAnonymizedExportCutSQL = `SELECT user_id,user_version::text,authority_version::text,privacy_epoch::text,
 legal_hold,legal_hold_version::text FROM identity.user_anonymize_cascades
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' FOR UPDATE`

func lockAnonymizedExportCut(ctx context.Context, tx pgx.Tx, scope UserAnonymizeExportScope, owner privacyPublicationIdentity) (uint64, error) {
	if owner.disposition != "anonymization-pending" || (owner.status != "suspended" && owner.status != "banned") {
		return 0, identity.ConflictError{}
	}
	var subject, version, authority, originalEpoch, originalHoldVersion string
	var held bool
	err := tx.QueryRow(ctx, lockAnonymizedExportCutSQL, string(scope.TenantID), string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10)).Scan(&subject, &version, &authority, &originalEpoch, &held, &originalHoldVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, identity.ConflictError{}
	}
	if err != nil {
		return 0, readFailure(ctx, err)
	}
	if subject != string(scope.UserID) {
		return 0, identity.ConflictError{}
	}
	cut, cutErr := strconv.ParseUint(originalEpoch, 10, 64)
	epoch, epochErr := strconv.ParseUint(owner.epoch, 10, 64)
	oldHold, oldHoldErr := strconv.ParseUint(originalHoldVersion, 10, 64)
	hold, holdErr := strconv.ParseUint(owner.holdVersion, 10, 64)
	if cutErr != nil || epochErr != nil || oldHoldErr != nil || holdErr != nil || cut < 2 || oldHold == 0 {
		return 0, identity.UnavailableError{}
	}
	if owner.version != version || owner.authority != authority || epoch < cut || hold < oldHold ||
		!anonymizedExportHoldMatches(held, owner.hold, hold-oldHold, epoch-cut) {
		return 0, identity.ConflictError{}
	}
	return cut, nil
}

func anonymizedExportHoldMatches(original, current bool, holdSteps, privacySteps uint64) bool {
	// Export admission cannot change privacy while the user is pending. The
	// native hold writer toggles once per version and only placement advances
	// privacy. Check the deltas without adding to a potentially saturated epoch.
	odd := holdSteps%2 != 0
	placements := holdSteps / 2
	if odd && !original {
		placements++
	}
	return (original != odd) == current && placements == privacySteps
}

// Use the existing unique (tenant_id,user_id,privacy_epoch) key to exclude
// other subjects and bound index traversal even for dense export histories.
const readAnonymizedExportPageSQL = `SELECT j.export_id,j.privacy_epoch::text FROM identity.privacy_export_jobs j
 WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.privacy_epoch>$3::text::numeric AND j.privacy_epoch<$4::text::numeric
 ORDER BY j.privacy_epoch LIMIT $5`

func readAnonymizedExportPage(ctx context.Context, tx pgx.Tx, scope UserAnonymizeExportScope, after, cut uint64, limit int) ([]UserAnonymizeExportJob, error) {
	rows, err := tx.Query(ctx, readAnonymizedExportPageSQL, string(scope.TenantID), string(scope.UserID),
		strconv.FormatUint(after, 10), strconv.FormatUint(cut, 10), limit)
	if err != nil {
		return nil, readFailure(ctx, err)
	}
	defer rows.Close()
	jobs := make([]UserAnonymizeExportJob, 0, limit)
	for rows.Next() {
		var rawID, rawEpoch string
		if err := rows.Scan(&rawID, &rawEpoch); err != nil {
			return nil, readFailure(ctx, err)
		}
		id, idErr := identity.ParsePrivacyExportJobID(rawID)
		epoch, epochErr := strconv.ParseUint(rawEpoch, 10, 64)
		if idErr != nil || epochErr != nil || epoch <= after || epoch >= cut || len(jobs) >= limit {
			return nil, identity.UnavailableError{}
		}
		jobs = append(jobs, UserAnonymizeExportJob{ExportID: id, PrivacyEpoch: epoch})
		after = epoch
	}
	if err := rows.Err(); err != nil {
		return nil, readFailure(ctx, err)
	}
	return jobs, nil
}
