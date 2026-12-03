//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
)

func TestPrivacyWorkerObjectPopulatedForwardUpgrade(t *testing.T) {
	ctx, db := newPrivacyWorkerSchemaDatabase(t)
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal("object migration backend", err)
	}
	apply := func(source migrations.Source) {
		t.Helper()
		runner, err := migrations.NewRunner(source, backend)
		if err != nil {
			t.Fatal("object migration runner", err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply object migration history", err)
		}
	}
	jobs := PrivacyExportJobMigrationSource{
		Base: PrivacyExportMigrationSource{
			Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11,
		}, Version: 12,
	}
	worker := PrivacyExportWorkerMigrationSource{Base: jobs, Version: 13, ValidationVersion: 14}
	apply(worker)
	if _, err := db.ExecContext(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version)
VALUES('object-upgrade','owner','active',3,4),('legacy-object','imported','banned',18446744073709551615,18446744073709551615)`); err != nil {
		t.Fatal("populate predecessor identities", err)
	}
	claim, err := NewPrivacyExportWorkerClaimID()
	if err != nil {
		t.Fatal("predecessor claim fixture", err)
	}
	// These rows prove compatibility with already-persisted producer metadata;
	// they grant no worker authority and are never passed to ReserveObject.
	for i, status := range []string{"queued", "running", "ready", "failed", "cancelled", "expired"} {
		var value [16]byte
		value[15] = byte(i + 1)
		exportID := base64.RawURLEncoding.EncodeToString(value[:])
		var storedClaim, generation, leaseUntil, deadline any
		if status == "running" || status == "ready" {
			storedClaim, generation = string(claim), "18446744073709551615"
			leaseUntil, deadline = "2026-03-04 08:01:00+00", "2026-03-04 08:02:00+00"
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO identity.privacy_export_jobs(
tenant_id,user_id,export_id,command_id,privacy_epoch,status,requested_at,snapshot_digest,receipt,
worker_claim_id,worker_generation,worker_lease_until,worker_deadline)
VALUES('object-upgrade','owner',$1,$1,$2,$3,'2026-03-04 08:00:00+00',decode(repeat('01',32),'hex'),decode('aabb','hex'),
$4,$5::numeric,$6::timestamptz,$7::timestamptz)`, exportID, i+1, status, storedClaim, generation, leaseUntil, deadline); err != nil {
			t.Fatalf("populate predecessor %s job: %v", status, err)
		}
	}
	snapshot := func() (string, string) {
		t.Helper()
		var users, jobs string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id)::text FROM identity.users u`).Scan(&users); err != nil {
			t.Fatal("read predecessor identities", err)
		}
		if err := db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(j) ORDER BY export_id)::text FROM identity.privacy_export_jobs j`).Scan(&jobs); err != nil {
			t.Fatal("read predecessor jobs", err)
		}
		return users, jobs
	}
	usersBefore, jobsBefore := snapshot()
	source := PrivacyExportObjectMigrationSource{Base: worker, Version: 15}
	for _, phase := range []string{"install", "replay"} {
		t.Run(phase, func(t *testing.T) {
			apply(source)
			usersAfter, jobsAfter := snapshot()
			if usersAfter != usersBefore || jobsAfter != jobsBefore {
				t.Fatal("object migration changed predecessor identity or worker rows")
			}
			var objects int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identity.privacy_export_objects`).Scan(&objects); err != nil || objects != 0 {
				t.Fatal("object migration manufactured reservations", err)
			}
		})
	}
	var runningExport [16]byte
	runningExport[15] = 2
	object, err := NewPrivacyExportWorkerObjectID()
	if err != nil {
		t.Fatal("object migration fixture", err)
	}
	referenceDigest := sha256.Sum256([]byte(object))
	if _, err := db.ExecContext(ctx, `INSERT INTO identity.privacy_export_objects(
tenant_id,user_id,export_id,worker_generation,object_id,object_ref_digest,snapshot_digest,privacy_epoch,claim_id,created_at,status)
SELECT tenant_id,user_id,export_id,worker_generation,$2,$3,snapshot_digest,privacy_epoch,worker_claim_id,requested_at,'staging'
FROM identity.privacy_export_jobs WHERE export_id=$1`, base64.RawURLEncoding.EncodeToString(runningExport[:]), string(object), referenceDigest[:]); err != nil {
		t.Fatal("populate predecessor object reservation", err)
	}
	objectSnapshot := func() (int64, string) {
		t.Helper()
		var node int64
		var row string
		if err := db.QueryRowContext(ctx, `SELECT pg_relation_filenode('identity.privacy_export_objects'::regclass)::bigint,
(to_jsonb(o)-ARRAY['manifest_record','manifest_digest','ciphertext_bytes','ciphertext_digest','sealed_at',
'published_at','erasure_operation_id','erasure_generation','erasure_reason','erasure_requested_at','erasure_deadline','erasure_legal_hold_version'])::text
FROM identity.privacy_export_objects o WHERE object_id=$1`, string(object)).Scan(&node, &row); err != nil {
			t.Fatal("read physical relation and predecessor object", err)
		}
		return node, row
	}
	nodeBefore, rowBefore := objectSnapshot()
	seal := PrivacyExportObjectSealMigrationSource{Base: source, Version: 16, ValidationVersion: 17}
	for _, phase := range []string{"seal install", "seal replay"} {
		t.Run(phase, func(t *testing.T) {
			apply(seal)
			node, row := objectSnapshot()
			users, jobs := snapshot()
			if node != nodeBefore || row != rowBefore || users != usersBefore || jobs != jobsBefore {
				t.Fatal("seal migration rewrote the populated object table or changed original rows")
			}
			var populated, validated int
			if err := db.QueryRowContext(ctx, `SELECT num_nonnulls(manifest_record,manifest_digest,ciphertext_bytes,ciphertext_digest,sealed_at),
(SELECT count(*) FROM pg_constraint WHERE conrelid='identity.privacy_export_objects'::regclass
  AND conname='identity_privacy_export_object_seal_shape' AND convalidated)
FROM identity.privacy_export_objects WHERE object_id=$1`, string(object)).Scan(&populated, &validated); err != nil || populated != 0 || validated != 1 {
				t.Fatal("seal migration did not preserve unsealed custody or validate its constraint", err)
			}
		})
	}
	if _, err := db.ExecContext(ctx, `UPDATE identity.privacy_export_objects SET status='sealed',manifest_record=decode('01','hex'),
manifest_digest=decode(repeat('02',32),'hex'),ciphertext_bytes=1024,ciphertext_digest=decode(repeat('03',32),'hex'),sealed_at=created_at
WHERE object_id=$1`, string(object)); err != nil {
		t.Fatal("populate predecessor sealed shape, without minting worker authority", err)
	}
	_, sealedBefore := objectSnapshot()
	publication := PrivacyExportObjectPublicationMigrationSource{Base: seal, Version: 18, ValidationVersion: 19}
	for _, phase := range []string{"publication install", "publication replay"} {
		t.Run(phase, func(t *testing.T) {
			apply(publication)
			node, row := objectSnapshot()
			users, jobs := snapshot()
			var untouched bool
			if err := db.QueryRowContext(ctx, `SELECT manifest_record=decode('01','hex') AND manifest_digest=decode(repeat('02',32),'hex')
AND ciphertext_bytes=1024 AND ciphertext_digest=decode(repeat('03',32),'hex') AND sealed_at=created_at
AND num_nonnulls(published_at,erasure_operation_id,erasure_generation,erasure_reason,erasure_requested_at,erasure_deadline,erasure_legal_hold_version)=0
FROM identity.privacy_export_objects WHERE object_id=$1`, string(object)).Scan(&untouched); err != nil || !untouched || node != nodeBefore || row != sealedBefore || users != usersBefore || jobs != jobsBefore {
				t.Fatal("publication migration changed retained custody or rewrote populated rows", err)
			}
		})
	}
}

// Reuse the committed journal, sealed snapshot, and exact claimed lease from
// TestPrivacyAllocationIntegration rather than inventing caller permission.
func provePrivacyObjectReservation(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease) PrivacyExportWorkerObjectReservation {
	t.Helper()
	record, ok := lease.Record()
	if !ok {
		t.Fatal("object fixture requires committed lease")
	}
	job := record.Job
	newObjectID := func() PrivacyExportWorkerObjectID {
		t.Helper()
		id, err := NewPrivacyExportWorkerObjectID()
		if err != nil {
			t.Fatal("object ID entropy unavailable", err)
		}
		return id
	}
	id := newObjectID()
	reservation, err := store.ReserveObject(ctx, lease, id)
	if err != nil {
		t.Fatal("reserve private object under exact current lease", err)
	}
	reserved, ok := reservation.Record()
	wantDigest := sha256.Sum256([]byte(id))
	if !ok || reserved.Job != job || reserved.ObjectID != id || reserved.Generation != record.Generation || reserved.ObjectReferenceDigest != wantDigest || reserved.ReservedAt.IsZero() {
		t.Fatal("object reservation did not bind exact job, generation, ID and reference digest")
	}
	var totalReservations int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_objects`).Scan(&totalReservations); err != nil {
		t.Fatal("read initial object reservation count", err)
	}
	assertRetained := func(t *testing.T) {
		t.Helper()
		var objectID, generation, epoch, claim, status, jobStatus string
		var digest, snapshotDigest []byte
		var createdAt time.Time
		if err := pool.Raw().QueryRow(ctx, `SELECT object_id,worker_generation::text,object_ref_digest,snapshot_digest,
privacy_epoch::text,claim_id,created_at,status FROM identity.privacy_export_objects
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`, string(job.TenantID), string(job.UserID), string(job.ExportID)).Scan(
			&objectID, &generation, &digest, &snapshotDigest, &epoch, &claim, &createdAt, &status); err != nil {
			t.Fatal("read retained object reservation", err)
		}
		snapshot := record.Snapshot.Record()
		if objectID != string(id) || generation != strconv.FormatUint(record.Generation, 10) || !bytes.Equal(digest, wantDigest[:]) ||
			!bytes.Equal(snapshotDigest, snapshot.Digest[:]) || epoch != strconv.FormatUint(snapshot.PrivacyEpoch, 10) || claim != string(record.ClaimID) ||
			!createdAt.Equal(reserved.ReservedAt) || status != "staging" {
			t.Fatal("reservation changed scope, receipt binding, original creation time or staging state")
		}
		var objects int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_objects WHERE export_id=$1`, string(job.ExportID)).Scan(&objects); err != nil || objects != 1 {
			t.Fatal("reservation created another retained object", err)
		}
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_objects`).Scan(&objects); err != nil || objects != totalReservations {
			t.Fatal("ineligible reservation created an object under another scope", err)
		}
		if err := pool.Raw().QueryRow(ctx, `SELECT status FROM identity.privacy_export_jobs WHERE export_id=$1`, string(job.ExportID)).Scan(&jobStatus); err != nil || jobStatus != "running" {
			t.Fatal("reservation published or terminalized the job", err)
		}
	}
	assertRetained(t)
	t.Run("same object retry retains original reservation", func(t *testing.T) {
		retry, err := store.ReserveObject(ctx, lease, id)
		if err != nil {
			t.Fatal("retry original object reservation", err)
		}
		got, ok := retry.Record()
		if !ok || got.Job != reserved.Job || got.ObjectID != reserved.ObjectID || got.Generation != reserved.Generation ||
			got.ObjectReferenceDigest != reserved.ObjectReferenceDigest || !got.ReservedAt.Equal(reserved.ReservedAt) {
			t.Fatal("retry replaced original object reservation metadata")
		}
		assertRetained(t)
	})
	deny := func(t *testing.T, selected PrivacyExportWorkerLease, objectID PrivacyExportWorkerObjectID) {
		t.Helper()
		result, err := store.ReserveObject(ctx, selected, objectID)
		if _, ok := result.Record(); err == nil || ok {
			t.Fatal("ineligible reservation returned object custody", err)
		}
		assertRetained(t)
	}
	t.Run("different object cannot replace retained reservation", func(t *testing.T) {
		deny(t, lease, newObjectID())
	})
	other, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("foreign scope fixture entropy", err)
	}
	otherClaim, err := NewPrivacyExportWorkerClaimID()
	if err != nil {
		t.Fatal("foreign claim fixture entropy", err)
	}
	for _, invalid := range []struct {
		name   string
		change func(*PrivacyExportWorkerLeaseRecord)
	}{
		{"wrong claim", func(r *PrivacyExportWorkerLeaseRecord) { r.ClaimID = otherClaim }},
		{"wrong generation", func(r *PrivacyExportWorkerLeaseRecord) { r.Generation++ }},
		{"wrong tenant", func(r *PrivacyExportWorkerLeaseRecord) { r.Job.TenantID = identity.TenantID(other) }},
		{"wrong subject", func(r *PrivacyExportWorkerLeaseRecord) { r.Job.UserID = identity.UserID(other) }},
		{"wrong export", func(r *PrivacyExportWorkerLeaseRecord) { r.Job.ExportID = identity.PrivacyExportJobID(other) }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			changed := lease
			invalid.change(&changed.value)
			deny(t, changed, id)
		})
	}
	t.Run("exact expired original lease denies even same object", func(t *testing.T) {
		expired := lease
		if err := pool.Raw().QueryRow(ctx, `UPDATE identity.privacy_export_jobs SET worker_lease_until=requested_at+interval '1 microsecond'
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 RETURNING worker_lease_until`, string(job.TenantID), string(job.UserID), string(job.ExportID)).Scan(&expired.value.LeaseUntil); err != nil {
			t.Fatal("expire original reservation fixture lease", err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs SET worker_lease_until=$4
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`, string(job.TenantID), string(job.UserID), string(job.ExportID), record.LeaseUntil); err != nil {
				t.Error("restore original fixture lease", err)
			}
		}()
		deny(t, expired, id)
	})
	for _, field := range []string{"privacy_epoch", "version"} {
		t.Run("advanced primary "+field+" denies same object", func(t *testing.T) {
			var original string
			if err := pool.Raw().QueryRow(ctx, "SELECT "+field+"::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2", string(job.TenantID), string(job.UserID)).Scan(&original); err != nil {
				t.Fatal("read original primary fence", err)
			}
			if _, err := pool.Raw().Exec(ctx, "UPDATE identity.users SET "+field+"="+field+"+1 WHERE tenant_id=$1 AND user_id=$2", string(job.TenantID), string(job.UserID)); err != nil {
				t.Fatal("advance original primary fence", err)
			}
			defer func() {
				if _, err := pool.Raw().Exec(ctx, "UPDATE identity.users SET "+field+"=$3::text::numeric WHERE tenant_id=$1 AND user_id=$2", string(job.TenantID), string(job.UserID), original); err != nil {
					t.Error("restore original primary fence", err)
				}
			}()
			deny(t, lease, id)
		})
	}
	assertRetained(t)
	return reservation
}
