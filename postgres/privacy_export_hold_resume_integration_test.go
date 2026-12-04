//go:build integration

package postgres

import (
	"context"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// Compose real staging custody and committed native cancellation. The two
// fixture-only hold CAS writes are not authenticated hold-writer coverage.
func provePrivacyExportHoldResume(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, reservation PrivacyExportWorkerObjectReservation) {
	t.Helper()
	leased, valid := lease.Record()
	reserved, hasReservation := reservation.Record()
	if !valid || !hasReservation || reserved.Job != leased.Job || reserved.Generation != leased.Generation || reservation.AlreadySealed() {
		t.Fatal("hold-resume fixture requires the original native staging reservation")
	}
	key := leased.Job
	var originalHold bool
	var originalVersion uint64
	if err := pool.Raw().QueryRow(ctx, `SELECT legal_hold,legal_hold_version FROM identity.users WHERE tenant_id=$1 AND user_id=$2`,
		string(key.TenantID), string(key.UserID)).Scan(&originalHold, &originalVersion); err != nil || originalHold || originalVersion == 0 || originalVersion > ^uint64(0)-2 {
		t.Fatal("hold-resume requires the exact unheld fixture identity", err)
	}
	heldVersion, releasedVersion := originalVersion+1, originalVersion+2
	readCustody := func() [3]string {
		t.Helper()
		var found [3]string
		if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(u)::text,to_jsonb(j)::text,to_jsonb(o)::text
FROM identity.users u JOIN identity.privacy_export_jobs j USING(tenant_id,user_id)
JOIN identity.privacy_export_objects o USING(tenant_id,user_id,export_id)
WHERE j.export_id=$1 AND j.tenant_id=$2 AND j.user_id=$3 AND o.object_id=$4`, string(key.ExportID),
			string(key.TenantID), string(key.UserID), string(reserved.ObjectID)).Scan(&found[0], &found[1], &found[2]); err != nil {
			t.Fatal("read exact hold-resume fixture custody", err)
		}
		return found
	}
	deny := func(t *testing.T, selected PrivacyExportWorkerJobKey, generation, release uint64) {
		t.Helper()
		before := readCustody()
		request, result, err := store.ResumeHeldErasure(ctx, selected, generation, release)
		if err == nil || request != (identity.ExportErasureRequest{}) || result != (identity.ExportErasureResult{}) || readCustody() != before {
			t.Fatal("ineligible hold release changed custody or disclosed erasure metadata", err)
		}
	}
	t.Run("unheld staging is not held erasure", func(t *testing.T) {
		deny(t, key, leased.Generation, originalVersion)
	})
	tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=$3::numeric
WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold AND legal_hold_version=$4::numeric`,
		string(key.TenantID), string(key.UserID), strconv.FormatUint(heldVersion, 10), strconv.FormatUint(originalVersion, 10))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("place only the exact fixture identity under a new hold version", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		tag, err := pool.Raw().Exec(cleanup, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=$4::numeric
WHERE tenant_id=$1 AND user_id=$2 AND ((legal_hold AND legal_hold_version=$5::numeric)
OR (NOT legal_hold AND legal_hold_version=$6::numeric))`, string(key.TenantID), string(key.UserID), originalHold,
			strconv.FormatUint(originalVersion, 10), strconv.FormatUint(heldVersion, 10), strconv.FormatUint(releasedVersion, 10))
		if err != nil || tag.RowsAffected() != 1 {
			t.Error("restore only the exact fixture hold state without replacing another version", err)
		}
	})
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("open native held-cancellation transaction", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	cancelled, err := applyPrivacyExportCancellation(ctx, tx, store.config.EvidenceKeys, key, leased.Generation)
	if err != nil || cancelled.Validate() != nil || cancelled.Status != identity.PrivacyExportCancelled ||
		cancelled.ErasureStatus != identity.PrivacyExportErasureRetainedUnderHold || cancelled.ErasureOperation == nil ||
		cancelled.ErasureOperation.Generation != 1 || cancelled.ErasureOperation.ReconciliationRequired {
		t.Fatal("native cancellation did not retain the exact staged object under hold", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit real held cancellation", err)
	}
	held, heldResult, err := store.ReadScheduledExportErasure(ctx, key, leased.Generation)
	if err != nil || held.Validate() != nil || held.Custody != identity.ExportErasureStagingReservation ||
		held.TenantID != key.TenantID || held.SubjectID != key.UserID || held.ExportID != key.ExportID ||
		held.ObjectGeneration != leased.Generation || held.PrivacyEpoch != leased.Snapshot.Record().PrivacyEpoch ||
		held.ReservationClaimID != identity.CommandID(leased.ClaimID) || !held.ReservedAt.Equal(reserved.ReservedAt) ||
		held.SnapshotDigest != leased.Snapshot.Record().Digest || held.ObjectReferenceDigest != reserved.ObjectReferenceDigest ||
		held.ManifestDigest != ([32]byte{}) || held.Reason != identity.ExportErasureLegalHold || held.LegalHoldVersion != heldVersion ||
		held.OperationID != cancelled.ErasureOperation.OperationID || held.Generation != 1 ||
		heldResult != (identity.ExportErasureResult{OperationID: held.OperationID, Generation: 1, State: identity.ExportErasureRetainedUnderHold}) {
		t.Fatal("held erasure lost the original reservation or claimed a physical effect", err)
	}
	var heldRequested time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT erasure_requested_at FROM identity.privacy_export_objects
WHERE export_id=$1 AND object_id=$2`, string(key.ExportID), string(reserved.ObjectID)).Scan(&heldRequested); err != nil {
		t.Fatal("read original held scheduling time", err)
	}
	wantStatus := identity.PrivacyExportStatusResult{ExportID: key.ExportID, Version: leased.Generation, Status: identity.PrivacyExportCancelled,
		ObjectState: "retained-encrypted-under-hold", Contributors: []identity.ContributorReceipt{},
		ErasureStatus: identity.PrivacyExportErasureRetainedUnderHold, ErasureOperation: cancelled.ErasureOperation}
	checkNativePrivacyExportStatus(t, ctx, store, key, wantStatus)
	t.Run("still-held primary cannot resume", func(t *testing.T) {
		deny(t, key, leased.Generation, heldVersion)
		deny(t, key, leased.Generation, releasedVersion)
	})
	tag, err = pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=$3::numeric
WHERE tenant_id=$1 AND user_id=$2 AND legal_hold AND legal_hold_version=$4::numeric`, string(key.TenantID), string(key.UserID),
		strconv.FormatUint(releasedVersion, 10), strconv.FormatUint(heldVersion, 10))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the exact acknowledged fixture hold version", err)
	}
	other, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("foreign hold-resume scope entropy", err)
	}
	for _, variant := range []struct {
		name       string
		key        PrivacyExportWorkerJobKey
		generation uint64
		release    uint64
	}{
		{"zero release", key, leased.Generation, 0},
		{"stale release", key, leased.Generation, heldVersion},
		{"future release", key, leased.Generation, releasedVersion + 1},
		{"zero object generation", key, 0, releasedVersion},
		{"foreign object generation", key, leased.Generation + 1, releasedVersion},
		{"foreign tenant", PrivacyExportWorkerJobKey{TenantID: identity.TenantID(other), UserID: key.UserID, ExportID: key.ExportID}, leased.Generation, releasedVersion},
		{"foreign subject", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: identity.UserID(other), ExportID: key.ExportID}, leased.Generation, releasedVersion},
		{"foreign export", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: key.UserID, ExportID: identity.PrivacyExportJobID(other)}, leased.Generation, releasedVersion},
	} {
		t.Run("hold resume denies "+variant.name, func(t *testing.T) {
			deny(t, variant.key, variant.generation, variant.release)
		})
	}
	t.Run("pending without a release generation is not a held object", func(t *testing.T) {
		tag, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_objects SET status='erasure-pending'
WHERE export_id=$1 AND object_id=$2 AND status='retained-encrypted-under-hold' AND erasure_operation_id=$3`,
			string(key.ExportID), string(reserved.ObjectID), string(held.OperationID))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("select only the fixture's original non-release pending shape", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			tag, err := pool.Raw().Exec(cleanup, `UPDATE identity.privacy_export_objects SET status='retained-encrypted-under-hold'
WHERE export_id=$1 AND object_id=$2 AND status='erasure-pending' AND erasure_operation_id=$3`,
				string(key.ExportID), string(reserved.ObjectID), string(held.OperationID))
			if err != nil || tag.RowsAffected() != 1 {
				t.Error("restore only the original held fixture object", err)
			}
		})
		deny(t, key, leased.Generation, releasedVersion)
	})
	var beforeResume time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&beforeResume); err != nil {
		t.Fatal("read primary release scheduling boundary", err)
	}
	resumed, pending, err := store.ResumeHeldErasure(ctx, key, leased.Generation, releasedVersion)
	if err != nil || resumed.Validate() != nil || resumed.OperationID == held.OperationID || resumed.Generation != held.Generation+1 ||
		resumed.LegalHoldVersion != releasedVersion || pending != (identity.ExportErasureResult{OperationID: resumed.OperationID, Generation: resumed.Generation, State: identity.ExportErasurePending}) {
		t.Fatal("released hold did not schedule one new pending erasure generation", err)
	}
	preserved := resumed
	preserved.OperationID, preserved.Generation, preserved.LegalHoldVersion, preserved.Deadline = held.OperationID, held.Generation, held.LegalHoldVersion, held.Deadline
	if !sameExportErasureRequest(preserved, held) {
		t.Fatal("hold release changed the original staged custody or erasure reason")
	}
	var requestedAt time.Time
	var retainedSealFields int
	if err := pool.Raw().QueryRow(ctx, `SELECT erasure_requested_at,
num_nonnulls(manifest_record,manifest_digest,ciphertext_bytes,ciphertext_digest,sealed_at,published_at)
FROM identity.privacy_export_objects WHERE export_id=$1 AND object_id=$2`, string(key.ExportID), string(reserved.ObjectID)).Scan(
		&requestedAt, &retainedSealFields); err != nil || requestedAt.Before(beforeResume) || !requestedAt.After(heldRequested) ||
		!resumed.Deadline.Equal(requestedAt.Add(24*time.Hour)) || !resumed.Deadline.After(held.Deadline) || retainedSealFields != 0 {
		t.Fatal("resumed cleanup did not retain unsealed custody with a fresh fixed deadline", err)
	}
	wantStatus.ObjectState, wantStatus.ErasureStatus = "erasure-pending", identity.PrivacyExportErasurePending
	wantStatus.ErasureOperation = &identity.PrivacyExportErasureOperation{OperationID: resumed.OperationID, Generation: resumed.Generation, ReconciliationRequired: true}
	checkNativePrivacyExportStatus(t, ctx, store, key, wantStatus)
	stable := readCustody()
	for range 3 {
		repeated, repeatedResult, err := store.ResumeHeldErasure(ctx, key, leased.Generation, releasedVersion)
		if err != nil || !sameExportErasureRequest(repeated, resumed) || repeatedResult != pending || readCustody() != stable {
			t.Fatal("same-release retry replaced the operation or renewed its deadline", err)
		}
		retained, result, err := store.ReadScheduledExportErasure(ctx, key, leased.Generation)
		if err != nil || !sameExportErasureRequest(retained, resumed) || result != pending || readCustody() != stable {
			t.Fatal("primary read changed the exact resumed erasure request", err)
		}
	}
	storage := &erasureStorageFixture{original: reserved.ObjectID,
		fence:        PrivacyExportErasureFence{TenantID: key.TenantID, SubjectID: key.UserID, LegalHoldVersion: heldVersion},
		beforeDelete: func() {}, beforeObserve: func() {}}
	consumer, err := NewPrivacyExportErasureConsumer(store, storage)
	if err != nil {
		t.Fatal("compose existing consumer to reject the superseded held operation", err)
	}
	for _, call := range []struct {
		name string
		run  func(context.Context, identity.ExportErasureRequest) (identity.ExportErasureResult, error)
	}{{"apply", consumer.ApplyExportErasure}, {"status", consumer.ExportErasureStatus}, {"reconcile", consumer.ReconcileExportErasure}} {
		t.Run("original held operation cannot "+call.name, func(t *testing.T) {
			result, err := call.run(ctx, held)
			if err == nil || result != (identity.ExportErasureResult{}) || storage.deletes != 0 || storage.observations != 0 || readCustody() != stable {
				t.Fatal("superseded held operation rearmed or contacted storage", err)
			}
		})
	}
	var attempts int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_erasure_attempts WHERE export_id=$1`,
		string(key.ExportID)).Scan(&attempts); err != nil || attempts != 0 {
		t.Fatal("hold resumption manufactured an erasure attempt or physical-effect evidence", err)
	}
	if status, err := store.ReadPrivacyExportStatus(ctx, key); err != nil || !reflect.DeepEqual(status, wantStatus) {
		t.Fatal("resumed job no longer exposes the exact pending generation", err)
	}
}
