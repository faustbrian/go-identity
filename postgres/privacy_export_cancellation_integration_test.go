//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Compose with the committed native seal before publication. Every mutation
// belongs to a borrowed transaction, so the existing worker fixture can resume
// unchanged. This proves scheduling only; no storage erasure is performed.
func provePrivacyExportCancellation(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, seal PrivacyExportWorkerObjectSeal) {
	t.Helper()
	sealed, ok := seal.Record()
	if !ok || sealed.Reservation.Generation != 1 || sealed.ManifestDigest == ([32]byte{}) {
		t.Fatal("cancellation fixture requires the original native generation-one seal")
	}
	key := sealed.Reservation.Job
	version := sealed.Reservation.Generation
	type querier interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}
	type custody struct {
		job, objects string
	}
	readCustody := func(t *testing.T, source querier) custody {
		t.Helper()
		var found custody
		if err := source.QueryRow(ctx, `SELECT to_jsonb(j)::text,
 COALESCE((SELECT jsonb_agg(to_jsonb(o) ORDER BY o.worker_generation)::text
 FROM identity.privacy_export_objects o WHERE o.export_id=j.export_id),'[]')
FROM identity.privacy_export_jobs j WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`,
			string(key.TenantID), string(key.UserID), string(key.ExportID)).Scan(&found.job, &found.objects); err != nil {
			t.Fatal("read exact cancellation fixture custody", err)
		}
		return found
	}
	original := readCustody(t, pool.Raw())
	var initialJob, initialObject string
	var originalManifest, originalManifestDigest []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT j.status,o.status,o.manifest_record,o.manifest_digest
FROM identity.privacy_export_jobs j JOIN identity.privacy_export_objects o USING(tenant_id,user_id,export_id)
WHERE j.export_id=$1 AND o.worker_generation=$2::numeric`, string(key.ExportID), strconv.FormatUint(version, 10)).Scan(
		&initialJob, &initialObject, &originalManifest, &originalManifestDigest); err != nil ||
		initialJob != "running" || initialObject != "sealed" || len(originalManifest) == 0 || !bytes.Equal(originalManifestDigest, sealed.ManifestDigest[:]) {
		t.Fatal("cancellation fixture must retain the real running job and authenticated archive", err)
	}
	borrow := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal("borrow primary cancellation transaction", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := tx.Rollback(cleanup); err != nil {
				t.Error("cancellation must leave commit ownership with the caller", err)
			}
			if readCustody(t, pool.Raw()) != original {
				t.Error("rolled-back cancellation changed the committed worker or object fixture")
			}
		})
		return tx
	}
	assertPending := func(t *testing.T, got identity.PrivacyExportCancelResult, err error) {
		t.Helper()
		if err != nil || got.Status != identity.PrivacyExportCancelled || got.ErasureStatus != identity.PrivacyExportErasurePending ||
			got.ErasureOperation == nil || got.ErasureOperation.OperationID == "" || got.ErasureOperation.Generation != 1 ||
			!got.ErasureOperation.ReconciliationRequired {
			t.Fatal("cancellation did not report known pending cleanup without claiming erased bytes", err)
		}
		if _, err := identity.ParseCommandID(string(got.ErasureOperation.OperationID)); err != nil {
			t.Fatal("pending cancellation returned a noncanonical erasure operation", err)
		}
	}
	type pendingObject struct {
		state, operation, generation, reason string
		requested, deadline                  time.Time
		manifest, manifestDigest             []byte
	}
	readPending := func(t *testing.T, tx pgx.Tx, generation uint64) pendingObject {
		t.Helper()
		var found pendingObject
		if err := tx.QueryRow(ctx, `SELECT status,erasure_operation_id,erasure_generation::text,erasure_reason,
erasure_requested_at,erasure_deadline,manifest_record,manifest_digest
FROM identity.privacy_export_objects WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND worker_generation=$4::numeric`,
			string(key.TenantID), string(key.UserID), string(key.ExportID), strconv.FormatUint(generation, 10)).Scan(
			&found.state, &found.operation, &found.generation, &found.reason, &found.requested, &found.deadline, &found.manifest, &found.manifestDigest); err != nil {
			t.Fatal("read cancellation scheduling inside the caller transaction", err)
		}
		if found.state != "erasure-pending" || found.operation == "" || found.generation != "1" ||
			found.reason != "job-terminated" || !found.deadline.After(found.requested) {
			t.Fatal("cancellation lost the exact pending operation, reason or original deadline")
		}
		return found
	}
	assertArchivePreserved := func(t *testing.T, found pendingObject) {
		t.Helper()
		if !bytes.Equal(found.manifest, originalManifest) || !bytes.Equal(found.manifestDigest, originalManifestDigest) {
			t.Fatal("cancellation changed the original authenticated archive manifest")
		}
	}

	other, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("foreign cancellation scope fixture entropy", err)
	}
	for _, variant := range []struct {
		name    string
		key     PrivacyExportWorkerJobKey
		version uint64
	}{
		{"stale version", key, version + 1},
		{"different tenant", PrivacyExportWorkerJobKey{TenantID: identity.TenantID(other), UserID: key.UserID, ExportID: key.ExportID}, version},
		{"different subject", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: identity.UserID(other), ExportID: key.ExportID}, version},
		{"different export", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: key.UserID, ExportID: identity.PrivacyExportJobID(other)}, version},
	} {
		t.Run("cancellation denies "+variant.name+" without metadata", func(t *testing.T) {
			tx := borrow(t)
			got, err := applyPrivacyExportCancellation(ctx, tx, store.config.EvidenceKeys, variant.key, variant.version)
			if err == nil || !reflect.DeepEqual(got, identity.PrivacyExportCancelResult{}) {
				t.Fatal("denied cancellation disclosed job or erasure metadata", err)
			}
			if readCustody(t, tx) != original {
				t.Fatal("denied cancellation changed job or object custody")
			}
		})
	}

	t.Run("caller rollback preserves sealed running custody", func(t *testing.T) {
		tx := borrow(t)
		got, err := applyPrivacyExportCancellation(ctx, tx, store.config.EvidenceKeys, key, version)
		assertPending(t, got, err)
		pending := readPending(t, tx, version)
		assertArchivePreserved(t, pending)
		if string(got.ErasureOperation.OperationID) != pending.operation {
			t.Fatal("cancellation returned another object's erasure operation")
		}
		var jobStatus string
		if err := tx.QueryRow(ctx, `SELECT status FROM identity.privacy_export_jobs WHERE export_id=$1`, string(key.ExportID)).Scan(&jobStatus); err != nil || jobStatus != "cancelled" {
			t.Fatal("cancellation did not terminalize the job inside the caller transaction", err)
		}
		if readCustody(t, pool.Raw()) != original {
			t.Fatal("borrowed cancellation exposed uncommitted custody through another connection")
		}
		first := readCustody(t, tx)
		for range 3 {
			repeated, err := applyPrivacyExportCancellation(ctx, tx, store.config.EvidenceKeys, key, version)
			assertPending(t, repeated, err)
			if !reflect.DeepEqual(repeated, got) || readCustody(t, tx) != first {
				t.Fatal("repeat cancellation changed the operation, deadline, manifest or terminal job", err)
			}
		}
	})

	t.Run("cancellation schedules older seal and current staging independently", func(t *testing.T) {
		tx := borrow(t)
		objectID, err := NewPrivacyExportWorkerObjectID()
		if err != nil {
			t.Fatal("current staging fixture object entropy", err)
		}
		claimID, err := NewPrivacyExportWorkerClaimID()
		if err != nil {
			t.Fatal("current staging fixture claim entropy", err)
		}
		currentVersion := version + 1
		digest := sha256.Sum256([]byte(objectID))
		// Only this transaction advances the incarnation. The staging row keeps
		// original admitted snapshot/epoch custody and has no invented seal.
		tag, err := tx.Exec(ctx, `UPDATE identity.privacy_export_jobs SET worker_generation=$4::numeric,worker_claim_id=$5
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND status='running' AND worker_generation=$6::numeric`,
			string(key.TenantID), string(key.UserID), string(key.ExportID), strconv.FormatUint(currentVersion, 10), string(claimID), strconv.FormatUint(version, 10))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("advance only the borrowed fixture's current worker incarnation", err)
		}
		tag, err = tx.Exec(ctx, `INSERT INTO identity.privacy_export_objects
(tenant_id,user_id,export_id,worker_generation,object_id,object_ref_digest,snapshot_digest,privacy_epoch,claim_id,created_at,status)
SELECT tenant_id,user_id,export_id,$4::numeric,$5,$6,snapshot_digest,privacy_epoch,$7,clock_timestamp(),'staging'
FROM identity.privacy_export_jobs WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`,
			string(key.TenantID), string(key.UserID), string(key.ExportID), strconv.FormatUint(currentVersion, 10), string(objectID), digest[:], string(claimID))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("retain an independently scoped unsealed current reservation", err)
		}
		got, err := applyPrivacyExportCancellation(ctx, tx, store.config.EvidenceKeys, key, currentVersion)
		assertPending(t, got, err)
		older := readPending(t, tx, version)
		current := readPending(t, tx, currentVersion)
		assertArchivePreserved(t, older)
		if older.operation == current.operation || string(got.ErasureOperation.OperationID) != current.operation {
			t.Fatal("distinct retained generations did not receive independent erasure operations")
		}
		if len(current.manifest) != 0 || len(current.manifestDigest) != 0 {
			t.Fatal("cancellation fabricated an archive manifest for unsealed staging custody")
		}
		for _, retained := range []struct {
			name           string
			generation     uint64
			pending        pendingObject
			objectID       PrivacyExportWorkerObjectID
			reference      [32]byte
			manifestDigest [32]byte
		}{
			{"older sealed cancellation custody remains readable", version, older, sealed.Reservation.ObjectID, sealed.Reservation.ObjectReferenceDigest, sealed.ManifestDigest},
			{"current unsealed cancellation custody remains readable", currentVersion, current, objectID, digest, [32]byte{}},
		} {
			t.Run(retained.name, func(t *testing.T) {
				observed, err := store.readScheduledExportErasure(ctx, tx, key, retained.generation)
				if err != nil {
					t.Fatal("exact cancelled generation did not recover its retained pending custody")
				}
				request := observed.request
				if request.Version != 1 || request.TenantID != key.TenantID || request.SubjectID != key.UserID || request.ExportID != key.ExportID ||
					request.PrivacyEpoch == 0 || request.ObjectGeneration != retained.generation || request.ManifestDigest != retained.manifestDigest ||
					request.ObjectReferenceDigest != retained.reference || string(request.OperationID) != retained.pending.operation || request.Generation != 1 ||
					request.Reason != identity.ExportErasureJobTerminated || !request.Deadline.Equal(retained.pending.deadline) || request.LegalHoldVersion == 0 ||
					observed.objectID != retained.objectID {
					t.Error("cancelled reader substituted the exact object's retained request custody")
				}
				wantResult := identity.ExportErasureResult{OperationID: identity.CommandID(retained.pending.operation), Generation: 1, State: identity.ExportErasurePending}
				if observed.result != wantResult {
					t.Error("cancelled reader lost the original pending operation or implied completed erasure")
				}
			})
		}
		for _, denied := range []struct {
			name       string
			key        PrivacyExportWorkerJobKey
			generation uint64
		}{
			{"malformed scope", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: key.UserID}, currentVersion},
			{"zero generation", key, 0},
			{"missing generation", key, currentVersion + 1},
			{"foreign tenant", PrivacyExportWorkerJobKey{TenantID: identity.TenantID(other), UserID: key.UserID, ExportID: key.ExportID}, currentVersion},
			{"foreign subject", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: identity.UserID(other), ExportID: key.ExportID}, currentVersion},
			{"foreign export", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: key.UserID, ExportID: identity.PrivacyExportJobID(other)}, currentVersion},
		} {
			t.Run("cancelled reader denies "+denied.name+" without custody", func(t *testing.T) {
				before := readCustody(t, tx)
				observed, err := store.readScheduledExportErasure(ctx, tx, denied.key, denied.generation)
				if err == nil || !reflect.DeepEqual(observed, scheduledExportErasure{}) {
					t.Error("denied cancelled read disclosed retained request or object custody")
				}
				if readCustody(t, tx) != before {
					t.Error("denied cancelled read changed the original object's custody")
				}
			})
		}
		first := readCustody(t, tx)
		for range 3 {
			repeated, err := applyPrivacyExportCancellation(ctx, tx, store.config.EvidenceKeys, key, currentVersion)
			assertPending(t, repeated, err)
			if !reflect.DeepEqual(repeated, got) || readCustody(t, tx) != first {
				t.Fatal("repeat cancellation renewed or replaced an older or current generation's erasure custody", err)
			}
		}
	})
}
