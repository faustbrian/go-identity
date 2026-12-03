//go:build integration

package postgres

import (
	"context"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// The scoped fixture advances only the parent incarnation. It does not claim
// production takeover support or create a successor object or download grant.
func proveLosingPrivacyExportGenerationErasure(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, seal PrivacyExportWorkerObjectSeal) {
	t.Helper()
	t.Run("losing generation retains independently readable erasure custody", func(t *testing.T) {
		original, hasLease := lease.Record()
		sealed, hasSeal := seal.Record()
		if !hasLease || !hasSeal || original.Generation >= privacyExportCancellationGenerationLimit ||
			sealed.Reservation.Job != original.Job || sealed.Reservation.Generation != original.Generation {
			t.Fatal("losing-generation fixture requires the genuine original lease and seal")
		}
		key := original.Job
		oldGeneration := strconv.FormatUint(original.Generation, 10)
		newGeneration := strconv.FormatUint(original.Generation+1, 10)
		newClaim, err := NewPrivacyExportWorkerClaimID()
		if err != nil {
			t.Fatal("successor fixture claim entropy", err)
		}
		tag, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs j
SET worker_generation=$6::numeric,worker_claim_id=$7
WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.export_id=$3 AND j.status='running'
 AND j.worker_generation=$4::numeric AND j.worker_claim_id=$5
 AND j.worker_lease_until=$9 AND j.worker_deadline=$10
 AND EXISTS (SELECT 1 FROM identity.privacy_export_objects o
  WHERE o.tenant_id=j.tenant_id AND o.user_id=j.user_id AND o.export_id=j.export_id
   AND o.worker_generation=$4::numeric AND o.object_id=$8 AND o.status='sealed'
   AND o.published_at IS NULL AND o.erasure_operation_id IS NULL AND o.erasure_generation IS NULL
   AND o.erasure_reason IS NULL AND o.erasure_requested_at IS NULL AND o.erasure_deadline IS NULL
   AND o.erasure_legal_hold_version IS NULL)`,
			string(key.TenantID), string(key.UserID), string(key.ExportID), oldGeneration, string(original.ClaimID),
			newGeneration, string(newClaim), string(sealed.Reservation.ObjectID), original.LeaseUntil, original.Deadline)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("advance only the exact running sealed fixture's parent incarnation", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if tag, err := pool.Raw().Exec(cleanup, `UPDATE identity.privacy_export_objects
SET status='sealed',published_at=NULL,erasure_operation_id=NULL,erasure_generation=NULL,
 erasure_reason=NULL,erasure_requested_at=NULL,erasure_deadline=NULL,erasure_legal_hold_version=NULL
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND worker_generation=$4::numeric AND object_id=$5`,
				string(key.TenantID), string(key.UserID), string(key.ExportID), oldGeneration, string(sealed.Reservation.ObjectID)); err != nil || tag.RowsAffected() != 1 {
				t.Error("restore the exact older sealed fixture and its originally null erasure fields", err)
			}
			if tag, err := pool.Raw().Exec(cleanup, `UPDATE identity.privacy_export_jobs
SET status='running',worker_generation=$4::numeric,worker_claim_id=$5
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`,
				string(key.TenantID), string(key.UserID), string(key.ExportID), oldGeneration, string(original.ClaimID)); err != nil || tag.RowsAffected() != 1 {
				t.Error("restore the exact original running parent incarnation", err)
			}
		})

		publication, err := store.PublishObject(ctx, lease, seal)
		pending, ok := publication.Record()
		if err != nil || !ok || pending.State != "erasure-pending" || !pending.PublishedAt.IsZero() ||
			pending.ErasureOperationID == "" || pending.ErasureGeneration != 1 {
			t.Fatal("real losing-generation publication did not schedule the genuine older seal", err)
		}
		retry, err := store.PublishObject(ctx, lease, seal)
		if replayed, ok := retry.Record(); err != nil || !ok || replayed != pending {
			t.Fatal("losing-generation publication replay changed the original pending operation", err)
		}
		var runningSuccessor bool
		var deadline time.Time
		var holdText string
		if err := pool.Raw().QueryRow(ctx, `SELECT j.status='running' AND j.worker_generation=$6::numeric
 AND j.worker_claim_id=$7 AND j.worker_lease_until=$8 AND j.worker_deadline=$9,
 o.erasure_deadline,o.erasure_legal_hold_version::text
FROM identity.privacy_export_jobs j JOIN identity.privacy_export_objects o USING (tenant_id,user_id,export_id)
WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.export_id=$3 AND o.worker_generation=$4::numeric AND o.object_id=$5`,
			string(key.TenantID), string(key.UserID), string(key.ExportID), oldGeneration, string(sealed.Reservation.ObjectID),
			newGeneration, string(newClaim), original.LeaseUntil, original.Deadline).Scan(&runningSuccessor, &deadline, &holdText); err != nil || !runningSuccessor {
			t.Fatal("older publication changed the newer running generation or claim", err)
		}
		holdVersion, err := strconv.ParseUint(holdText, 10, 64)
		if err != nil || holdVersion == 0 {
			t.Fatal("losing-generation publication lost the captured legal hold fence", err)
		}
		snapshot := original.Snapshot.Record()
		expectedRequest := identity.ExportErasureRequest{
			Version: 1, TenantID: key.TenantID, SubjectID: key.UserID, ExportID: key.ExportID,
			ObjectGeneration: original.Generation, PrivacyEpoch: snapshot.PrivacyEpoch, Custody: identity.ExportErasureSealedArchive,
			SnapshotDigest: snapshot.Digest, ReservationClaimID: identity.CommandID(original.ClaimID),
			ReservedAt: sealed.Reservation.ReservedAt.UTC(), ManifestDigest: sealed.ManifestDigest,
			ObjectReferenceDigest: sealed.Reservation.ObjectReferenceDigest, OperationID: pending.ErasureOperationID,
			Generation: pending.ErasureGeneration, Reason: identity.ExportErasureLosingGeneration,
			Deadline: deadline.UTC(), LegalHoldVersion: holdVersion,
		}
		expectedResult := identity.ExportErasureResult{OperationID: pending.ErasureOperationID, Generation: pending.ErasureGeneration, State: identity.ExportErasurePending}
		assertHistoricalCustody := func(t *testing.T) {
			t.Helper()
			if request, result, err := store.ReadScheduledExportErasure(ctx, key, original.Generation+1); err == nil ||
				request != (identity.ExportErasureRequest{}) || result != (identity.ExportErasureResult{}) {
				t.Fatal("successor without a scheduled object returned known erasure custody", err)
			}
			request, result, err := store.ReadScheduledExportErasure(ctx, key, original.Generation)
			request.ReservedAt, request.Deadline = request.ReservedAt.UTC(), request.Deadline.UTC()
			if err != nil || request.Validate() != nil || request != expectedRequest || result != expectedResult {
				t.Fatal("newer parent hid or changed the genuine older scheduled operation, claim, seal or losing-generation reason", err)
			}
		}
		t.Run("running successor preserves historical reader", assertHistoricalCustody)
		t.Run("ready successor preserves historical reader", func(t *testing.T) {
			if tag, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs SET status='ready'
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND status='running'
 AND worker_generation=$4::numeric AND worker_claim_id=$5`,
				string(key.TenantID), string(key.UserID), string(key.ExportID), newGeneration, string(newClaim)); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("set only the successor fixture status for the historical reader", err)
			}
			assertHistoricalCustody(t)
		})
		t.Run("live current generation cannot reuse the historical denial", func(t *testing.T) {
			if tag, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs SET worker_generation=$4::numeric,worker_claim_id=$5
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND status='ready'
 AND worker_generation=$6::numeric AND worker_claim_id=$7`,
				string(key.TenantID), string(key.UserID), string(key.ExportID), oldGeneration, string(original.ClaimID), newGeneration, string(newClaim)); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("make the retained exact schedule current only in this fixture", err)
			}
			if request, result, err := store.ReadScheduledExportErasure(ctx, key, original.Generation); err == nil ||
				request != (identity.ExportErasureRequest{}) || result != (identity.ExportErasureResult{}) {
				t.Fatal("live current generation reused the historical erasure attempt", err)
			}
		})
	})
}
