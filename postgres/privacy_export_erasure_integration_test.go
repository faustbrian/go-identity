//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func checkNativeExportErasureReconciliation(t *testing.T, ctx context.Context, store *PrivacyExportWorkerStore, key PrivacyExportWorkerJobKey, generation uint64, object PrivacyExportWorkerObjectID) {
	t.Helper()
	request, initial, err := store.ReadScheduledExportErasure(ctx, key, generation)
	if err != nil || initial.State != identity.ExportErasurePending {
		t.Fatal("load original already-denied pending object", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		// The isolated fixture deletes its exact child before tearing down the
		// object. Production retains the attempt and has no cascading deletion.
		if _, err := store.pool.Raw().Exec(cleanup, `DELETE FROM identity.privacy_export_erasure_attempts
WHERE operation_id=$1 AND export_id=$2`, string(request.OperationID), string(key.ExportID)); err != nil {
			t.Error("clean up fixture erasure attempt", err)
		}
	})
	storage := &erasureStorageFixture{
		original: object,
		fence:    PrivacyExportErasureFence{TenantID: key.TenantID, SubjectID: key.UserID, LegalHoldVersion: request.LegalHoldVersion},
	}
	consumer, err := NewPrivacyExportErasureConsumer(store, storage)
	if err != nil {
		t.Fatal("configure exact local-effect boundary", err)
	}
	read := func(wantState string, wantAttempts int, wantEvidence string) {
		t.Helper()
		var state, evidence string
		var count int
		err := store.pool.Raw().QueryRow(ctx, `SELECT o.status,count(a.operation_id),coalesce(max(a.evidence),'')
FROM identity.privacy_export_objects o LEFT JOIN identity.privacy_export_erasure_attempts a
 ON a.operation_id=o.erasure_operation_id
WHERE o.export_id=$1 AND o.object_id=$2 GROUP BY o.status`, string(key.ExportID), string(object)).Scan(&state, &count, &evidence)
		if err != nil || state != wantState || count != wantAttempts || evidence != wantEvidence {
			t.Fatal("primary object and attempt checkpoint diverged", state, count, evidence, err)
		}
	}
	changed := request
	changed.LegalHoldVersion++
	if out, err := consumer.ApplyExportErasure(ctx, changed); err == nil || out != (identity.ExportErasureResult{}) || storage.deletes != 0 {
		t.Fatal("substituted request contacted storage or returned erasure custody", err)
	}
	read("erasure-pending", 0, "")
	t.Run("current legal hold retains the object without calling storage", func(t *testing.T) {
		tag, err := store.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1
WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold AND legal_hold_version=$3::numeric`,
			string(key.TenantID), string(key.UserID), strconv.FormatUint(request.LegalHoldVersion, 10))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("place exact scheduled subject under current hold", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if _, err := store.pool.Raw().Exec(cleanup, `UPDATE identity.users SET legal_hold=false,legal_hold_version=$3::numeric
WHERE tenant_id=$1 AND user_id=$2`, string(key.TenantID), string(key.UserID), strconv.FormatUint(request.LegalHoldVersion, 10)); err != nil {
				t.Error("restore isolated fixture hold state", err)
			}
			// This is test-only reset of the shared fixture, not hold release or
			// a supported rescheduling path in the consumer.
			if _, err := store.pool.Raw().Exec(cleanup, `UPDATE identity.privacy_export_objects SET status='erasure-pending'
WHERE export_id=$1 AND object_id=$2 AND erasure_operation_id=$3`, string(key.ExportID), string(object), string(request.OperationID)); err != nil {
				t.Error("restore isolated fixture pending object", err)
			}
		})
		want := initial
		want.State = identity.ExportErasureRetainedUnderHold
		if out, err := consumer.ApplyExportErasure(ctx, request); err != nil || out != want || storage.deletes != 0 {
			t.Fatal("current hold did not cause protected retention without deletion", err)
		}
		read("retained-encrypted-under-hold", 0, "")
	})
	storage.beforeDelete = func() {
		read("erasure-outcome-unknown", 1, "")
		var found string
		if err := store.pool.Raw().QueryRow(ctx, `SELECT status FROM identity.privacy_export_objects
WHERE export_id=$1 AND object_id=$2 FOR UPDATE NOWAIT`, string(key.ExportID), string(object)).Scan(&found); err != nil || found != "erasure-outcome-unknown" {
			t.Fatal("storage deletion ran with the original database lock still held", err)
		}
	}
	storage.beforeObserve = func() {
		var found string
		if err := store.pool.Raw().QueryRow(ctx, `SELECT status FROM identity.privacy_export_objects
WHERE export_id=$1 AND object_id=$2 FOR UPDATE NOWAIT`, string(key.ExportID), string(object)).Scan(&found); err != nil || found != "erasure-outcome-unknown" {
			t.Fatal("read-only storage observation held an original database lock", err)
		}
	}
	unknown := initial
	unknown.State = identity.ExportErasureOutcomeUnknown
	if out, err := consumer.ApplyExportErasure(ctx, request); err != nil || out != unknown || storage.deletes != 1 {
		t.Fatal("unconfirmed delete did not retain the exact unknown attempt", err)
	}
	if out, err := consumer.ApplyExportErasure(ctx, request); err != nil || out != unknown || storage.deletes != 1 {
		t.Fatal("replay repeated the external delete or fabricated a result", err)
	}
	if out, err := consumer.ExportErasureStatus(ctx, request); err != nil || out != unknown || storage.observations != 0 {
		t.Fatal("status unexpectedly contacted storage or lost the known uncertainty", err)
	}
	if out, err := consumer.ReconcileExportErasure(ctx, request); err != nil || out != unknown || storage.observations != 1 || storage.deletes != 1 {
		t.Fatal("unproved absence allowed terminal erasure or repeated deletion", err)
	}
	read("erasure-outcome-unknown", 1, "")
	storage.absent = true
	done := initial
	done.State = identity.ExportErasureErased
	if out, err := consumer.ReconcileExportErasure(ctx, request); err != nil || out != done || storage.observations != 2 || storage.deletes != 1 {
		t.Fatal("authoritative absence did not settle the original attempt", err)
	}
	if out, err := consumer.ApplyExportErasure(ctx, request); err != nil || out != done || storage.observations != 2 || storage.deletes != 1 {
		t.Fatal("terminal replay ran another external effect", err)
	}
	read("erased", 1, "confirmed-absent")
}

type erasureStorageFixture struct {
	original      PrivacyExportWorkerObjectID
	fence         PrivacyExportErasureFence
	beforeDelete  func()
	beforeObserve func()
	absent        bool
	deletes       int
	observations  int
}

func (s *erasureStorageFixture) DeleteObject(_ context.Context, fence PrivacyExportErasureFence, object PrivacyExportWorkerObjectID) error {
	if object != s.original || fence != s.fence {
		return errors.New("fixture received a foreign object or hold version")
	}
	s.deletes++
	s.beforeDelete()
	return errors.New("fixture lost the delete acknowledgement")
}

func (s *erasureStorageFixture) ObserveObjectAbsence(_ context.Context, object PrivacyExportWorkerObjectID) (bool, error) {
	if object != s.original {
		return false, errors.New("fixture received a foreign object")
	}
	s.observations++
	s.beforeObserve()
	return s.absent, nil
}
