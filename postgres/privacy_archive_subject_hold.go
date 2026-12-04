package postgres

import (
	"context"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// privacyArchiveHoldState is provisional inside the caller's primary Work.
// It is not evidence that the file gate can be released or a hold acknowledged.
type privacyArchiveHoldState struct {
	held         bool
	version      uint64
	privacyEpoch uint64
}

// applyPrivacyArchiveHold borrows the authenticated hold command's primary
// transaction. Authorization, protected audit, command receipt and commit
// belong to that owner. This function never contacts or unlocks storage.
func applyPrivacyArchiveHold(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, subject identity.UserID, expectedHoldVersion uint64, held bool) (privacyArchiveHoldState, error) {
	var zero privacyArchiveHoldState
	_, tenantErr := identity.ParseSubjectID(string(tenant))
	_, subjectErr := identity.ParseSubjectID(string(subject))
	if ctx == nil || tx == nil || tenantErr != nil || subjectErr != nil || expectedHoldVersion == 0 || expectedHoldVersion == ^uint64(0) {
		return zero, identity.InvalidInputError{Field: "privacy_archive_hold"}
	}
	var state privacyArchiveHoldState
	var holdVersion, epoch string
	boundVersion := strconv.FormatUint(expectedHoldVersion, 10)
	err := tx.QueryRow(ctx, applyPrivacyArchiveHoldSQL, string(tenant), string(subject), held, boundVersion).Scan(&state.held, &holdVersion, &epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ConflictError{}
	}
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	version, versionErr := strconv.ParseUint(holdVersion, 10, 64)
	privacyEpoch, epochErr := strconv.ParseUint(epoch, 10, 64)
	if versionErr != nil || epochErr != nil || state.held != held || version != expectedHoldVersion+1 || privacyEpoch == 0 {
		return zero, identity.UnavailableError{}
	}
	state.version, state.privacyEpoch = version, privacyEpoch
	return state, nil
}

// applyPrivacyArchiveHoldForWork also closes the only previously eligible
// export for this subject in the same transaction. The new epoch already
// denies older downloads without visiting their rows. Their storage remains
// fenced independently; this command neither scans old jobs nor calls storage.
// The caller must abort its Work on any error, including after the CAS.
func applyPrivacyArchiveHoldForWork(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, subject identity.UserID, expectedHoldVersion uint64, held bool, keys []identity.PrivacyExportEvidenceKey) (privacyArchiveHoldState, error) {
	var zero privacyArchiveHoldState
	if len(keys) == 0 || len(keys) > 32 {
		return zero, identity.InvalidInputError{Field: "privacy_archive_hold"}
	}
	state, err := applyPrivacyArchiveHold(ctx, tx, tenant, subject, expectedHoldVersion, held)
	if err != nil {
		return zero, err
	}
	if !held {
		return state, nil
	}
	// Admission and worker mutations follow the same subject-first lock order.
	// The CAS holds that lock until the caller owns a commit or a rollback.
	previousEpoch := strconv.FormatUint(state.privacyEpoch-1, 10)
	var export string
	err = tx.QueryRow(ctx, previousPrivacyArchiveHoldExportSQL, string(tenant), string(subject), previousEpoch).Scan(&export)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	key := PrivacyExportWorkerJobKey{TenantID: tenant, UserID: subject, ExportID: identity.PrivacyExportJobID(export)}
	if !validPrivacyWorkerJobKey(key) {
		return zero, identity.UnavailableError{}
	}
	owner, err := lockPrivacyExportOwner(ctx, tx, key)
	if err != nil {
		return zero, err
	}
	if !owner.hold || owner.holdVersion != strconv.FormatUint(state.version, 10) || owner.epoch != strconv.FormatUint(state.privacyEpoch, 10) {
		return zero, identity.UnavailableError{}
	}
	job, err := readRetainedPrivacyExportJob(ctx, tx, keys, key)
	if err != nil {
		return zero, err
	}
	if job.admission.Snapshot.PrivacyEpoch != state.privacyEpoch-1 {
		return zero, identity.UnavailableError{}
	}
	if _, err := cancelLockedPrivacyExport(ctx, tx, job, owner); err != nil {
		return zero, err
	}
	return state, nil
}

// Placement invalidates every earlier admitted archive even if its job still
// says ready. Release never restores that captured privacy epoch. The exact
// subject and predecessor hold version form a single-row concurrency fence.
const applyPrivacyArchiveHoldSQL = `UPDATE identity.users SET legal_hold=$3,
 legal_hold_version=legal_hold_version+1,
 privacy_epoch=CASE WHEN $3::boolean THEN privacy_epoch+1 ELSE privacy_epoch END
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold<>$3 AND legal_hold_version=$4::numeric
 AND (NOT $3::boolean OR privacy_epoch<18446744073709551615::numeric)
 RETURNING legal_hold,legal_hold_version::text,privacy_epoch::text`

const previousPrivacyArchiveHoldExportSQL = `SELECT export_id FROM identity.privacy_export_jobs
 WHERE tenant_id=$1 AND user_id=$2 AND privacy_epoch=$3::numeric`
