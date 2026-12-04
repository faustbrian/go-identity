//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// The allocation fixture supplies real committed request, lease and reservation
// custody. Failure schedules cleanup; this witness never invokes storage.
func provePrivacyWorkerFinalizationFailure(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, reservation PrivacyExportWorkerObjectReservation) {
	t.Helper()
	leased, valid := lease.Record()
	reserved, hasReservation := reservation.Record()
	if !valid || !hasReservation || reserved.Job != leased.Job || reserved.Generation != leased.Generation || reservation.AlreadySealed() {
		t.Fatal("failure fixture requires the original live lease and native staging reservation")
	}
	job := leased.Job
	readCustody := func() [2]string {
		t.Helper()
		var found [2]string
		if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(j)::text,
 COALESCE((SELECT jsonb_agg(to_jsonb(o) ORDER BY o.worker_generation)::text
 FROM identity.privacy_export_objects o WHERE o.export_id=j.export_id),'[]')
FROM identity.privacy_export_jobs j WHERE j.export_id=$1 AND j.tenant_id=$2 AND j.user_id=$3`,
			string(job.ExportID), string(job.TenantID), string(job.UserID)).Scan(&found[0], &found[1]); err != nil {
			t.Fatal("read exact failed-finalization custody", err)
		}
		return found
	}
	original := readCustody()
	deny := func(t *testing.T, selected PrivacyExportWorkerLease) {
		t.Helper()
		result, err := store.FailFinalization(ctx, selected)
		if err == nil || !reflect.DeepEqual(result, identity.PrivacyExportCancelResult{}) || readCustody() != original {
			t.Fatal("ineligible worker changed custody or disclosed a failure result", err)
		}
	}
	for _, variant := range []struct {
		name   string
		change func(*PrivacyExportWorkerLease)
	}{
		{"claim", func(l *PrivacyExportWorkerLease) {
			claim, err := NewPrivacyExportWorkerClaimID()
			if err != nil {
				t.Fatal("foreign claim entropy", err)
			}
			l.value.ClaimID = claim
		}},
		{"generation", func(l *PrivacyExportWorkerLease) { l.value.Generation++ }},
		{"lease token", func(l *PrivacyExportWorkerLease) { l.value.LeaseUntil = l.value.LeaseUntil.Add(-time.Microsecond) }},
		{"hard deadline", func(l *PrivacyExportWorkerLease) { l.value.Deadline = l.value.Deadline.Add(time.Microsecond) }},
	} {
		t.Run("substituted "+variant.name+" cannot fail the worker", func(t *testing.T) {
			foreign := lease
			variant.change(&foreign)
			deny(t, foreign)
		})
	}

	t.Run("expired exact running lease cannot finalize", func(t *testing.T) {
		expired := lease
		expired.value.LeaseUntil = time.UnixMicro(leased.Snapshot.Record().RequestedAtMicroseconds).Add(time.Microsecond)
		expired.value.Deadline = expired.value.LeaseUntil
		changed, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs SET worker_lease_until=$4,worker_deadline=$4
WHERE export_id=$1 AND tenant_id=$2 AND user_id=$3 AND status='running' AND worker_claim_id=$5
AND worker_generation=$6::numeric AND $4::timestamptz<clock_timestamp()`, string(job.ExportID), string(job.TenantID), string(job.UserID),
			expired.value.LeaseUntil, string(leased.ClaimID), strconv.FormatUint(leased.Generation, 10))
		if err != nil || changed.RowsAffected() != 1 {
			t.Fatal("expire only the exact running fixture lease", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			changed, err := pool.Raw().Exec(cleanup, `UPDATE identity.privacy_export_jobs SET worker_lease_until=$4,worker_deadline=$5
WHERE export_id=$1 AND tenant_id=$2 AND user_id=$3 AND status='running' AND worker_claim_id=$6
AND worker_generation=$7::numeric`, string(job.ExportID), string(job.TenantID), string(job.UserID), leased.LeaseUntil, leased.Deadline,
				string(leased.ClaimID), strconv.FormatUint(leased.Generation, 10))
			if err != nil || changed.RowsAffected() != 1 || readCustody() != original {
				t.Error("restore only the original running fixture lease", err)
			}
		})
		before := readCustody()
		result, err := store.FailFinalization(ctx, expired)
		if err == nil || !reflect.DeepEqual(result, identity.PrivacyExportCancelResult{}) || readCustody() != before {
			t.Fatal("expired running worker committed failure or cleanup", err)
		}
	})

	t.Run("failed job write rolls back earlier staging cleanup", func(t *testing.T) {
		digest := sha256.Sum256([]byte(reserved.ObjectID))
		name := fmt.Sprintf("fixture_privacy_failure_%x", digest[:8])
		function := pgx.Identifier{"identity", name}.Sanitize()
		trigger := pgx.Identifier{name}.Sanitize()
		// Canonical export IDs contain no SQL quoting characters. The trigger
		// affects only this fixture, including when another session updates jobs.
		if _, err := identity.ParsePrivacyExportJobID(string(job.ExportID)); err != nil {
			t.Fatal("rollback trigger requires a canonical fixture export", err)
		}
		install := `CREATE FUNCTION ` + function + `() RETURNS trigger LANGUAGE plpgsql AS $fixture$
BEGIN
 IF NEW.export_id=TG_ARGV[0] AND NEW.status='failed' AND EXISTS (
  SELECT 1 FROM identity.privacy_export_objects o WHERE o.export_id=NEW.export_id
  AND o.tenant_id=NEW.tenant_id AND o.user_id=NEW.user_id AND o.status='erasure-pending'
 ) THEN RAISE EXCEPTION 'fixture refused failed job after staging cleanup'; END IF;
 RETURN NEW;
END; $fixture$;
CREATE TRIGGER ` + trigger + ` BEFORE UPDATE OF status ON identity.privacy_export_jobs
FOR EACH ROW EXECUTE FUNCTION ` + function + `('` + string(job.ExportID) + `')`
		if _, err := pool.Raw().Exec(ctx, install); err != nil {
			t.Fatal("install scoped failed-finalization rollback trigger", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if _, err := pool.Raw().Exec(cleanup, `DROP TRIGGER `+trigger+` ON identity.privacy_export_jobs; DROP FUNCTION `+function+`()`); err != nil {
				t.Error("remove scoped failed-finalization rollback trigger", err)
			}
		})
		deny(t, lease)
	})

	result, err := store.FailFinalization(ctx, lease)
	if err != nil || result.Validate() != nil || result.Status != identity.PrivacyExportFailed ||
		result.ErasureStatus != identity.PrivacyExportErasurePending || result.ErasureOperation == nil ||
		result.ErasureOperation.Generation != 1 || !result.ErasureOperation.ReconciliationRequired {
		t.Fatal("known finalization failure did not commit pending cleanup", err)
	}
	operation := result.ErasureOperation.OperationID
	if operation == identity.CommandID(reserved.ObjectID) || operation == identity.CommandID(leased.ClaimID) ||
		operation == identity.CommandID(job.ExportID) || operation == leased.Snapshot.Record().CommandID {
		t.Fatal("staging cleanup reused an admission, worker or object identity")
	}
	request, pending, err := store.ReadScheduledExportErasure(ctx, job, leased.Generation)
	snapshot := leased.Snapshot.Record()
	if err != nil || request.Validate() != nil || request.Custody != identity.ExportErasureStagingReservation ||
		request.TenantID != job.TenantID || request.SubjectID != job.UserID || request.ExportID != job.ExportID ||
		request.ObjectGeneration != leased.Generation || request.PrivacyEpoch != snapshot.PrivacyEpoch ||
		request.SnapshotDigest != snapshot.Digest || request.ReservationClaimID != identity.CommandID(leased.ClaimID) ||
		!request.ReservedAt.Equal(reserved.ReservedAt) || request.ObjectReferenceDigest != reserved.ObjectReferenceDigest ||
		request.ManifestDigest != ([32]byte{}) || request.OperationID != operation || request.Generation != 1 ||
		request.Reason != identity.ExportErasureJobTerminated || request.LegalHoldVersion == 0 ||
		pending != (identity.ExportErasureResult{OperationID: operation, Generation: 1, State: identity.ExportErasurePending}) {
		t.Fatal("failure scheduler substituted staged custody or claimed a physical effect", err)
	}
	var jobState, objectState string
	var sealedFields int
	var requestedAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT j.status,o.status,
num_nonnulls(o.manifest_record,o.manifest_digest,o.ciphertext_bytes,o.ciphertext_digest,o.sealed_at,o.published_at),o.erasure_requested_at
FROM identity.privacy_export_jobs j JOIN identity.privacy_export_objects o USING(tenant_id,user_id,export_id)
WHERE j.export_id=$1 AND j.tenant_id=$2 AND j.user_id=$3 AND o.object_id=$4`,
		string(job.ExportID), string(job.TenantID), string(job.UserID), string(reserved.ObjectID)).Scan(
		&jobState, &objectState, &sealedFields, &requestedAt); err != nil || jobState != "failed" || objectState != "erasure-pending" ||
		sealedFields != 0 || requestedAt.Before(reserved.ReservedAt) || !request.Deadline.Equal(requestedAt.Add(24*time.Hour)) {
		t.Fatal("failure did not atomically retain unsealed cleanup without publication", err)
	}
	failed := readCustody()
	assertRepeat := func() {
		t.Helper()
		repeated, err := store.FailFinalization(ctx, lease)
		if err != nil || !reflect.DeepEqual(repeated, result) || readCustody() != failed {
			t.Fatal("exact failed readback rewrote custody or renewed cleanup", err)
		}
		repeatedRequest, repeatedPending, err := store.ReadScheduledExportErasure(ctx, job, leased.Generation)
		if err != nil || !sameExportErasureRequest(repeatedRequest, request) || repeatedPending != pending {
			t.Fatal("failure retry changed the original operation, generation or deadline", err)
		}
	}
	assertRepeat()
	var primaryNow time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&primaryNow); err != nil {
		t.Fatal("read primary lease-expiry boundary", err)
	}
	if remaining := leased.LeaseUntil.Sub(primaryNow); remaining >= 0 {
		timer := time.NewTimer(remaining + time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal("wait for already-failed lease expiry", ctx.Err())
		}
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&primaryNow); err != nil || primaryNow.Before(leased.LeaseUntil) {
		t.Fatal("failed readback fixture has not crossed its primary lease expiry", err)
	}
	assertRepeat()
}

func assertPrivacyWorkerCannotFailPublished(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease) {
	t.Helper()
	leased, valid := lease.Record()
	if !valid {
		t.Fatal("published failure denial requires the original native worker lease")
	}
	read := func() string {
		t.Helper()
		var custody string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object('job',to_jsonb(j),'object',to_jsonb(o))::text
FROM identity.privacy_export_jobs j JOIN identity.privacy_export_objects o USING(tenant_id,user_id,export_id)
WHERE j.export_id=$1 AND j.tenant_id=$2 AND j.user_id=$3 AND o.worker_generation=$4::numeric
AND j.status='ready' AND o.status='published'`, string(leased.Job.ExportID), string(leased.Job.TenantID), string(leased.Job.UserID),
			strconv.FormatUint(leased.Generation, 10)).Scan(&custody); err != nil {
			t.Fatal("read genuinely published failure-denial fixture", err)
		}
		return custody
	}
	original := read()
	result, err := store.FailFinalization(ctx, lease)
	if err == nil || !reflect.DeepEqual(result, identity.PrivacyExportCancelResult{}) || read() != original {
		t.Fatal("worker failure replaced a committed ready publication", err)
	}
}
