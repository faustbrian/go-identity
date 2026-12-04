//go:build integration

package postgres

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// This opt-in witness uses the admission's minimum real TTL. Ordinary native
// integration runs must not wait fifteen minutes or manufacture manifest expiry.
func TestPrivacyExportInitialExpiryIntegration(t *testing.T) {
	if os.Getenv("IDENTITY_PRIVACY_REAL_EXPIRY_WITNESS") != "1" {
		t.Skip("set IDENTITY_PRIVACY_REAL_EXPIRY_WITNESS=1 for the bounded real-expiry witness")
	}
	runPrivacyAllocationIntegration(t, provePrivacyInitialExpiredArchiveConfirmation)
}

func provePrivacyInitialExpiredArchiveConfirmation(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, seal PrivacyExportWorkerObjectSeal, manifest identity.PrivacyExportSealedManifestRecordV1) {
	t.Helper()
	sealed, ok := seal.Record()
	if !ok || manifest.ExpiresAtMicroseconds-manifest.CreatedAtMicroseconds != (15*time.Minute).Microseconds() || manifest.Digest != sealed.ManifestDigest {
		t.Fatal("real-expiry witness requires the original authenticated fifteen-minute seal")
	}
	job := sealed.Reservation.Job
	published, err := store.PublishObject(ctx, lease, seal)
	publication, ok := published.Record()
	expiresAt := time.UnixMicro(manifest.ExpiresAtMicroseconds).UTC()
	if err != nil || !ok || publication.State != "published" || !publication.PublishedAt.Before(expiresAt) {
		t.Fatal("publish the retained archive before its original authenticated expiry", err)
	}
	var primaryNow time.Time
	readPrimaryTime := func() {
		t.Helper()
		if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&primaryNow); err != nil {
			t.Fatal("read primary time without changing the archive or clock", err)
		}
	}
	readPrimaryTime()
	if !primaryNow.Before(expiresAt) || expiresAt.Sub(primaryNow) > 15*time.Minute {
		t.Fatal("published archive did not retain its original future expiry")
	}
	t.Logf("waiting for original authenticated expiry at %s; primary remaining=%s", expiresAt.Format(time.RFC3339Nano), expiresAt.Sub(primaryNow))
	for primaryNow.Before(expiresAt) {
		timer := time.NewTimer(expiresAt.Sub(primaryNow) + time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			t.Fatal("bounded real-expiry witness expired before the primary reached manifest expiry", ctx.Err())
		case <-timer.C:
		}
		readPrimaryTime()
	}
	expired, err := store.PublishObject(ctx, lease, seal)
	denied, ok := expired.Record()
	if err != nil || !ok || denied.State != "erasure-pending" || denied.ErasureGeneration != 1 || denied.ErasureOperationID == "" {
		t.Fatal("exact published lease/seal replay did not durably schedule genuine expiry", err)
	}
	request, pending, err := store.ReadScheduledExportErasure(ctx, job, sealed.Reservation.Generation)
	wantPending := identity.ExportErasureResult{OperationID: denied.ErasureOperationID, Generation: 1, State: identity.ExportErasurePending}
	if err != nil || pending != wantPending || request.Version != 1 || request.Generation != 1 || request.LegalHoldVersion != 1 ||
		request.ObjectGeneration != sealed.Reservation.Generation || request.ManifestDigest != manifest.Digest ||
		request.ObjectReferenceDigest != sealed.Reservation.ObjectReferenceDigest || request.Custody != identity.ExportErasureSealedArchive || request.Reason != identity.ExportErasureLifetimeExpired {
		t.Fatal("scheduled request lost the exact original pending version-one expired archive", err)
	}
	objectGeneration := strconv.FormatUint(request.ObjectGeneration, 10)
	assertAttemptCount := func(want int) {
		t.Helper()
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_erasure_attempts
WHERE export_id=$1 AND object_generation=$2::numeric`, string(job.ExportID), objectGeneration).Scan(&count); err != nil || count != want {
			t.Fatal("confirmation changed or lost the original erasure attempt history", count, err)
		}
	}
	assertPendingConfirmation := func() {
		t.Helper()
		if err := store.ConfirmInitialExpiredArchiveErasure(ctx, request); err != nil {
			t.Fatal("direct consumer cannot confirm the genuinely expired original unheld pending archive", err)
		}
		replayed, status, err := store.ReadScheduledExportErasure(ctx, job, request.ObjectGeneration)
		if err != nil || !sameExportErasureRequest(replayed, request) || status != wantPending {
			t.Fatal("read-only confirmation changed the exact scheduled request or pending outcome", err)
		}
		assertAttemptCount(0)
	}
	assertRejected := func(t *testing.T, selected identity.ExportErasureRequest) {
		t.Helper()
		var conflict identity.ConflictError
		if err := store.ConfirmInitialExpiredArchiveErasure(ctx, selected); !errors.As(err, &conflict) {
			t.Fatal("non-initial expiry evidence was not rejected as a conflict", err)
		}
	}
	assertPendingConfirmation()
	assertPendingConfirmation()
	for _, changed := range []struct {
		name   string
		change func(*identity.ExportErasureRequest)
	}{
		{"manifest", func(r *identity.ExportErasureRequest) { r.ManifestDigest[0] ^= 1 }},
		{"object reference", func(r *identity.ExportErasureRequest) { r.ObjectReferenceDigest[0] ^= 1 }},
		{"erasure generation", func(r *identity.ExportErasureRequest) { r.Generation++ }},
		{"hold version", func(r *identity.ExportErasureRequest) { r.LegalHoldVersion++ }},
		{"deadline", func(r *identity.ExportErasureRequest) { r.Deadline = r.Deadline.Add(time.Microsecond) }},
	} {
		t.Run("changed request "+changed.name, func(t *testing.T) {
			selected := request
			changed.change(&selected)
			assertRejected(t, selected)
			assertAttemptCount(0)
		})
	}
	for _, current := range []struct {
		name    string
		held    bool
		version uint64
	}{
		{"a new current hold", true, 2},
		{"a later current release", false, 3},
	} {
		t.Run(current.name, func(t *testing.T) {
			// These reversible changes affect only this disposable subject. They
			// do not create the original expiry, schedule a successor or release
			// a real hold through the consumer being qualified here.
			tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=$4::numeric
WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold AND legal_hold_version=1`, string(job.TenantID), string(job.UserID), current.held, strconv.FormatUint(current.version, 10))
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("install exact current-hold denial fixture", err)
			}
			t.Cleanup(func() {
				cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				tag, err := pool.Raw().Exec(cleanup, `UPDATE identity.users SET legal_hold=false,legal_hold_version=1
WHERE tenant_id=$1 AND user_id=$2 AND legal_hold=$3 AND legal_hold_version=$4::numeric`, string(job.TenantID), string(job.UserID), current.held, strconv.FormatUint(current.version, 10))
				if err != nil || tag.RowsAffected() != 1 {
					t.Error("restore disposable subject's original unheld version", err)
				}
			})
			assertRejected(t, request)
			assertAttemptCount(0)
		})
	}
	t.Run("expired erasure deadline", func(t *testing.T) {
		var deadline time.Time
		if err := pool.Raw().QueryRow(ctx, `UPDATE identity.privacy_export_objects SET erasure_deadline=clock_timestamp()
WHERE export_id=$1 AND worker_generation=$2::numeric AND erasure_operation_id=$3 RETURNING erasure_deadline`,
			string(job.ExportID), objectGeneration, string(request.OperationID)).Scan(&deadline); err != nil {
			t.Fatal("install disposable expired send-window fixture", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			tag, err := pool.Raw().Exec(cleanup, `UPDATE identity.privacy_export_objects SET erasure_deadline=$4
WHERE export_id=$1 AND worker_generation=$2::numeric AND erasure_operation_id=$3`, string(job.ExportID), objectGeneration, string(request.OperationID), request.Deadline)
			if err != nil || tag.RowsAffected() != 1 {
				t.Error("restore disposable object's original send window", err)
			}
		})
		selected, status, err := store.ReadScheduledExportErasure(ctx, job, request.ObjectGeneration)
		if err != nil || !selected.Deadline.Equal(deadline) || status != wantPending {
			t.Fatal("deadline denial fixture lost the exact pending request", err)
		}
		assertRejected(t, selected)
		assertAttemptCount(0)
	})
	assertPendingConfirmation()
	t.Run("established pending attempt", func(t *testing.T) {
		// A retained attempt must block initialization even if its parent is
		// still pending; the normal consumer below also proves the armed state.
		readPrimaryTime()
		args := append(exportErasureAttemptFence(request).arguments(), primaryNow)
		tag, err := pool.Raw().Exec(ctx, armExportErasureAttemptSQL, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("install exact disposable established-attempt fixture", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			tag, err := pool.Raw().Exec(cleanup, `DELETE FROM identity.privacy_export_erasure_attempts
WHERE operation_id=$1 AND export_id=$2 AND object_generation=$3::numeric`, string(request.OperationID), string(job.ExportID), objectGeneration)
			if err != nil || tag.RowsAffected() != 1 {
				t.Error("remove exact disposable established attempt", err)
			}
		})
		assertRejected(t, request)
		assertAttemptCount(1)
	})
	assertPendingConfirmation()
	t.Run("normally armed erasure attempt", func(t *testing.T) {
		storage := &erasureStorageFixture{original: sealed.Reservation.ObjectID,
			fence: PrivacyExportErasureFence{TenantID: job.TenantID, SubjectID: job.UserID, LegalHoldVersion: 1}, beforeDelete: func() {}}
		consumer, err := NewPrivacyExportErasureConsumer(store, storage)
		if err != nil {
			t.Fatal("configure normal erasure consumer for the same retained object", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if _, err := pool.Raw().Exec(cleanup, `DELETE FROM identity.privacy_export_erasure_attempts
WHERE operation_id=$1 AND export_id=$2 AND object_generation=$3::numeric`, string(request.OperationID), string(job.ExportID), objectGeneration); err != nil {
				t.Error("remove exact disposable armed attempt before object teardown", err)
			}
		})
		unknown := wantPending
		unknown.State = identity.ExportErasureOutcomeUnknown
		if result, err := consumer.ApplyExportErasure(ctx, request); err != nil || result != unknown || storage.deletes != 1 {
			t.Fatal("normal consumer did not retain its one armed attempt", err)
		}
		assertRejected(t, request)
		assertAttemptCount(1)
		if storage.deletes != 1 || storage.observations != 0 {
			t.Fatal("confirmation contacted storage or dispatched another erasure")
		}
	})
}
