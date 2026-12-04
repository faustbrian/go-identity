//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// Compose with the original authenticated primary job/manifest integration.
// This proves the database decision only; no storage I/O occurs here.
func provePrivacyObjectPublication(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, seal PrivacyExportWorkerObjectSeal, manifestRecord identity.PrivacyExportSealedManifestRecordV1) {
	t.Helper()
	sealed, ok := seal.Record()
	if !ok {
		t.Fatal("publication fixture requires an actual committed seal")
	}
	job := sealed.Reservation.Job
	proveLosingPrivacyExportGenerationErasure(t, ctx, pool, store, lease, seal)
	provePrivacyExportCancellation(t, ctx, pool, store, seal)
	publicReceipts := make([]identity.ContributorReceipt, 0, len(manifestRecord.Fragments))
	for _, fragment := range manifestRecord.Fragments {
		receipt := identity.ContributorReceipt{Owner: fragment.ContributorID, Digest: fragment.ContentDigest, Status: identity.ContributorCompleted}
		if fragment.Classification == identity.PrivacyExportFragmentNotApplicable {
			receipt.Status, receipt.OmissionReason = identity.ContributorOmitted, "not-applicable"
		}
		publicReceipts = append(publicReceipts, receipt)
	}
	status := identity.PrivacyExportStatusResult{ExportID: job.ExportID, Version: sealed.Reservation.Generation, Status: identity.PrivacyExportRunning, ObjectState: "sealed",
		Contributors: publicReceipts, ExpiresAt: time.UnixMicro(manifestRecord.ExpiresAtMicroseconds).UTC(), ErasureStatus: identity.PrivacyExportErasureNotRequired}
	checkNativePrivacyExportStatus(t, ctx, store, job, status)
	read := func(t *testing.T) (string, string, string, *time.Time, *string, *string) {
		t.Helper()
		var jobState, objectState, manifest string
		var publishedAt *time.Time
		var operation, generation *string
		if err := pool.Raw().QueryRow(ctx, `SELECT j.status,o.status,encode(o.manifest_digest,'hex'),o.published_at,
o.erasure_operation_id,o.erasure_generation::text FROM identity.privacy_export_jobs j
JOIN identity.privacy_export_objects o USING (tenant_id,user_id,export_id)
WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.export_id=$3 AND o.object_id=$4`,
			string(job.TenantID), string(job.UserID), string(job.ExportID), string(sealed.Reservation.ObjectID)).Scan(
			&jobState, &objectState, &manifest, &publishedAt, &operation, &generation); err != nil {
			t.Fatal("read exact publication and erasure custody", err)
		}
		return jobState, objectState, manifest, publishedAt, operation, generation
	}
	jobState, objectState, manifest, publishedAt, operation, generation := read(t)
	if jobState != "running" || objectState != "sealed" || publishedAt != nil || operation != nil || generation != nil {
		t.Fatal("seal is not the expected private starting state")
	}
	t.Run("substituted seal cannot publish or schedule deletion", func(t *testing.T) {
		foreign := seal
		foreign.value.ManifestDigest[0] ^= 1
		result, err := store.PublishObject(ctx, lease, foreign)
		if _, ok := result.Record(); err == nil || ok {
			t.Fatal("substituted seal returned known publication custody", err)
		}
		job, object, digest, at, operation, generation := read(t)
		if job != "running" || object != "sealed" || manifest != digest || at != nil || operation != nil || generation != nil {
			t.Fatal("an ineligible call changed either owner row")
		}
	})
	t.Run("job write failure rolls back an earlier object publication", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION identity.fixture_deny_privacy_ready() RETURNS trigger LANGUAGE plpgsql
AS $fixture$ BEGIN RAISE EXCEPTION 'fixture refused ready transition'; END; $fixture$;
CREATE TRIGGER fixture_deny_privacy_ready BEFORE UPDATE OF status ON identity.privacy_export_jobs
FOR EACH ROW WHEN (NEW.status='ready') EXECUTE FUNCTION identity.fixture_deny_privacy_ready()`); err != nil {
			t.Fatal("install rollback fixture", err)
		}
		t.Cleanup(func() {
			if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER fixture_deny_privacy_ready ON identity.privacy_export_jobs;
DROP FUNCTION identity.fixture_deny_privacy_ready()`); err != nil {
				t.Error("remove rollback fixture", err)
			}
		})
		result, err := store.PublishObject(ctx, lease, seal)
		if _, ok := result.Record(); err == nil || ok {
			t.Fatal("failed second write returned publication custody", err)
		}
		job, object, digest, at, operation, generation := read(t)
		if job != "running" || object != "sealed" || digest != manifest || at != nil || operation != nil || generation != nil {
			t.Fatal("job write failure left a partly published result")
		}
	})
	t.Run("same-generation heartbeat does not authorize deletion", func(t *testing.T) {
		key := lease.value.Job
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs SET worker_lease_until=worker_lease_until+interval '1 second'
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`, string(key.TenantID), string(key.UserID), string(key.ExportID)); err != nil {
			t.Fatal("advance same-generation lease", err)
		}
		t.Cleanup(func() {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs SET worker_lease_until=$4
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`, string(key.TenantID), string(key.UserID), string(key.ExportID), lease.value.LeaseUntil); err != nil {
				t.Error("restore fixture lease", err)
			}
		})
		result, err := store.PublishObject(ctx, lease, seal)
		if _, ok := result.Record(); err == nil || ok {
			t.Fatal("superseded lease affected the live generation", err)
		}
		job, object, digest, at, operation, generation := read(t)
		if job != "running" || object != "sealed" || digest != manifest || at != nil || operation != nil || generation != nil {
			t.Fatal("superseded lease scheduled deletion or changed live custody")
		}
	})
	t.Run("publish once and recover the original committed time", func(t *testing.T) {
		started := time.Now()
		result, err := store.PublishObject(ctx, lease, seal)
		t.Logf("first native PublishObject elapsed=%s, including current-authority reads and atomic PostgreSQL commit", time.Since(started))
		original, ok := result.Record()
		if err != nil || !ok || original.State != "published" || original.PublishedAt.Before(sealed.SealedAt) || original.ErasureOperationID != "" {
			t.Fatal("current sealed object cannot become uniquely published", err)
		}
		job, object, digest, at, operation, generation := read(t)
		if job != "ready" || object != "published" || manifest != digest || at == nil || !at.Equal(original.PublishedAt) || operation != nil || generation != nil {
			t.Fatal("ready and published do not agree on the exact immutable seal")
		}
		ready := status
		ready.Status, ready.ObjectState = identity.PrivacyExportReady, "published"
		checkNativePrivacyExportStatus(t, ctx, store, sealed.Reservation.Job, ready)
		if out, err := store.ReserveObject(ctx, lease, sealed.Reservation.ObjectID); err == nil || out != (PrivacyExportWorkerObjectReservation{}) {
			t.Fatal("reservation recovery reopened a published job for writing", err)
		}
		assertPrivacyWorkerCannotFailPublished(t, ctx, pool, store, lease)
		for sample := range 3 {
			started := time.Now()
			retry, err := store.PublishObject(ctx, lease, seal)
			t.Logf("exact native PublishObject read-back %d elapsed=%s", sample+1, time.Since(started))
			copy, ok := retry.Record()
			if err != nil || !ok || copy != original {
				t.Fatal("exact publication read-back changed the original outcome", err)
			}
		}
		provePrivacyDownloadReadySelection(t, ctx, pool, store, lease, seal, original.PublishedAt)
		t.Run("releasing an archive hold cannot revive earlier downloads", func(t *testing.T) {
			provePrivacyArchiveSubjectHoldTransition(t, ctx, pool, store, lease)
		})
	})
	t.Run("advanced primary privacy epoch denies and schedules the exact object", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET privacy_epoch=privacy_epoch+1
WHERE tenant_id=$1 AND user_id=$2`, string(job.TenantID), string(job.UserID)); err != nil {
			t.Fatal("advance original privacy fence", err)
		}
		result, err := store.PublishObject(ctx, lease, seal)
		first, ok := result.Record()
		if err != nil || !ok || first.State != "erasure-pending" || first.ErasureGeneration != 1 {
			t.Fatal("authoritatively stale custody was not denied and scheduled", err)
		}
		if _, err := identity.ParseCommandID(string(first.ErasureOperationID)); err != nil {
			t.Fatal("erasure operation ID is not a canonical, nonzero random ID")
		}
		job, object, digest, at, operation, generation := read(t)
		if job != "cancelled" || object != "erasure-pending" || digest != manifest || at == nil || operation == nil || *operation != string(first.ErasureOperationID) || generation == nil || *generation != "1" {
			t.Fatal("stale published job did not atomically retain denial and original object provenance")
		}
		retry, err := store.PublishObject(ctx, lease, seal)
		copy, ok := retry.Record()
		if err != nil || !ok || copy != first {
			t.Fatal("retry resurrected an object or changed its erasure operation", err)
		}
		checkScheduledExportErasureStatus(t, ctx, store, lease, sealed, first)
		pending := status
		pending.Status, pending.ObjectState, pending.ErasureStatus = identity.PrivacyExportCancelled, "erasure-pending", identity.PrivacyExportErasurePending
		pending.ErasureOperation = &identity.PrivacyExportErasureOperation{OperationID: first.ErasureOperationID, Generation: first.ErasureGeneration, ReconciliationRequired: true}
		checkNativePrivacyExportStatus(t, ctx, store, sealed.Reservation.Job, pending)
		checkNativeExportErasureReconciliation(t, ctx, store, sealed.Reservation.Job, sealed.Reservation.Generation, sealed.Reservation.ObjectID)
	})
}
