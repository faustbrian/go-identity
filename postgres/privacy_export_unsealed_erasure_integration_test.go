//go:build integration

package postgres

import (
	"context"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Compose with an independently allocated native reservation before any seal.
// The provider below simulates lost acknowledgement and authoritative absence;
// it never deletes a file or proves physical erasure of an actual archive.
func proveCommittedUnsealedExportErasure(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, reservation PrivacyExportWorkerObjectReservation) {
	t.Helper()
	reserved, ok := reservation.Record()
	if !ok || reserved.ObjectID == "" || reserved.ObjectReferenceDigest == ([32]byte{}) || reserved.ReservedAt.IsZero() {
		t.Fatal("unsealed erasure requires the actual committed native reservation")
	}
	key, version := reserved.Job, reserved.Generation
	if request, result, err := store.ReadScheduledExportErasure(ctx, key, version); err == nil || request != (identity.ExportErasureRequest{}) || result != (identity.ExportErasureResult{}) {
		t.Fatal("running staging object disclosed scheduled erasure custody", err)
	}
	initialStatus, err := store.ReadPrivacyExportStatus(ctx, key)
	if err != nil || initialStatus.Status != identity.PrivacyExportRunning || initialStatus.Version != version || initialStatus.ObjectState != "staging" ||
		initialStatus.ErasureStatus != identity.PrivacyExportErasureNotRequired || initialStatus.ErasureOperation != nil {
		t.Fatal("unsealed fixture must start as the actual running staging incarnation", err)
	}

	tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal("begin caller-owned unsealed cancellation transaction", err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	owner, err := lockPrivacyExportOwner(ctx, tx, key)
	if err != nil || owner.hold {
		t.Fatal("unsealed erasure fixture requires the current unheld owner", err)
	}
	job, err := readRetainedPrivacyExportJob(ctx, tx, store.config.EvidenceKeys, key)
	if err != nil || job.status != identity.PrivacyExportRunning || job.record.Generation != version {
		t.Fatal("authenticate original admission and observed worker incarnation", err)
	}
	snapshot := job.admission.Snapshot
	claim := identity.CommandID(job.record.ClaimID)
	hold, err := strconv.ParseUint(owner.holdVersion, 10, 64)
	if err != nil || hold == 0 {
		t.Fatal("read original legal hold fence", err)
	}
	var authenticUnsealed bool
	if err := tx.QueryRow(ctx, `SELECT status='staging' AND snapshot_digest=$6 AND privacy_epoch=$7::numeric
 AND claim_id=$8 AND object_ref_digest=$9 AND created_at=$10
 AND manifest_record IS NULL AND manifest_digest IS NULL AND ciphertext_bytes IS NULL
 AND ciphertext_digest IS NULL AND sealed_at IS NULL AND published_at IS NULL AND erasure_operation_id IS NULL
FROM identity.privacy_export_objects
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND worker_generation=$4::numeric AND object_id=$5`,
		string(key.TenantID), string(key.UserID), string(key.ExportID), strconv.FormatUint(version, 10), string(reserved.ObjectID),
		snapshot.Digest[:], strconv.FormatUint(snapshot.PrivacyEpoch, 10), string(claim), reserved.ObjectReferenceDigest[:], reserved.ReservedAt).Scan(&authenticUnsealed); err != nil || !authenticUnsealed {
		t.Fatal("native reservation did not retain exact original custody with genuinely absent seal columns", err)
	}
	cancellation, err := applyPrivacyExportCancellation(ctx, tx, store.config.EvidenceKeys, key, version)
	if err != nil || cancellation.Status != identity.PrivacyExportCancelled || cancellation.ErasureStatus != identity.PrivacyExportErasurePending ||
		cancellation.ErasureOperation == nil || cancellation.ErasureOperation.Generation != 1 || !cancellation.ErasureOperation.ReconciliationRequired {
		t.Fatal("unsealed cancellation did not provisionally deny download and schedule the original reservation", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit unsealed cancellation before invoking erasure", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		// Registered after the fixture's cleanup, so this exact child is removed
		// first. Production retains journal custody without cascading deletion.
		if _, err := pool.Raw().Exec(cleanup, `DELETE FROM identity.privacy_export_erasure_attempts
WHERE operation_id=$1 AND export_id=$2 AND object_generation=$3::numeric AND erasure_generation=$4::numeric`,
			string(cancellation.ErasureOperation.OperationID), string(key.ExportID), strconv.FormatUint(version, 10),
			strconv.FormatUint(cancellation.ErasureOperation.Generation, 10)); err != nil {
			t.Error("remove only the unsealed fixture's own erasure attempt", err)
		}
	})

	request, pending, err := store.ReadScheduledExportErasure(ctx, key, version)
	if err != nil || request.Validate() != nil || request.Version != 1 || request.TenantID != key.TenantID || request.SubjectID != key.UserID || request.ExportID != key.ExportID ||
		request.ObjectGeneration != version || request.PrivacyEpoch != snapshot.PrivacyEpoch || request.Custody != identity.ExportErasureStagingReservation ||
		request.SnapshotDigest != snapshot.Digest || request.ReservationClaimID != claim || !request.ReservedAt.Equal(reserved.ReservedAt) ||
		request.ManifestDigest != ([32]byte{}) || request.ObjectReferenceDigest != reserved.ObjectReferenceDigest ||
		request.OperationID != cancellation.ErasureOperation.OperationID || request.Generation != cancellation.ErasureOperation.Generation ||
		request.Reason != identity.ExportErasureJobTerminated || request.LegalHoldVersion != hold || !request.Deadline.After(request.ReservedAt) ||
		pending != (identity.ExportErasureResult{OperationID: request.OperationID, Generation: request.Generation, State: identity.ExportErasurePending}) {
		t.Fatal("fresh scheduled read lost committed unsealed reservation, admission or cancellation custody", err)
	}
	assertPublicStatus := func(want identity.PrivacyExportErasureStatus, reconcile bool) {
		t.Helper()
		status, err := store.ReadPrivacyExportStatus(ctx, key)
		if err != nil || status.Validate() != nil || status.ExportID != key.ExportID || status.Version != version || status.Status != identity.PrivacyExportCancelled ||
			status.ObjectState != string(want) || status.ErasureStatus != want || status.Contributors == nil || len(status.Contributors) != 0 || !status.ExpiresAt.IsZero() ||
			status.ErasureOperation == nil || status.ErasureOperation.OperationID != request.OperationID || status.ErasureOperation.Generation != request.Generation ||
			status.ErasureOperation.ReconciliationRequired != reconcile {
			t.Fatal("public cancelled status lost the exact unresolved or completed unsealed operation", err)
		}
	}
	assertPublicStatus(identity.PrivacyExportErasurePending, true)
	storage := &erasureStorageFixture{original: reserved.ObjectID,
		fence: PrivacyExportErasureFence{TenantID: key.TenantID, SubjectID: key.UserID, LegalHoldVersion: request.LegalHoldVersion}}
	assertCommittedAttempt := func(state, evidence string) {
		t.Helper()
		var exact bool
		// A separate connection must see the committed denial and acquire the
		// object lock before the simulated provider observes any effect.
		if err := pool.Raw().QueryRow(ctx, `SELECT j.status='cancelled' AND o.status=$6
 AND o.manifest_record IS NULL AND o.manifest_digest IS NULL AND o.ciphertext_bytes IS NULL
 AND o.ciphertext_digest IS NULL AND o.sealed_at IS NULL AND o.published_at IS NULL
 AND o.snapshot_digest=$7 AND o.privacy_epoch=$8::numeric AND o.claim_id=$9 AND o.created_at=$10
 AND o.object_ref_digest=$11 AND o.erasure_operation_id=$12 AND o.erasure_generation=$13::numeric
 AND o.erasure_reason=$14 AND o.erasure_deadline=$15 AND o.erasure_legal_hold_version=$16::numeric
FROM identity.privacy_export_objects o JOIN identity.privacy_export_jobs j USING(tenant_id,user_id,export_id)
WHERE o.tenant_id=$1 AND o.user_id=$2 AND o.export_id=$3 AND o.worker_generation=$4::numeric AND o.object_id=$5
FOR UPDATE OF o NOWAIT`, string(key.TenantID), string(key.UserID), string(key.ExportID), strconv.FormatUint(version, 10), string(reserved.ObjectID), state,
			request.SnapshotDigest[:], strconv.FormatUint(request.PrivacyEpoch, 10), string(claim), reserved.ReservedAt,
			request.ObjectReferenceDigest[:], string(request.OperationID), strconv.FormatUint(request.Generation, 10), string(request.Reason), request.Deadline,
			strconv.FormatUint(request.LegalHoldVersion, 10)).Scan(&exact); err != nil || !exact {
			t.Fatal("provider did not observe committed exact unsealed denial with database locks released", err)
		}
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*),coalesce(bool_and(
 export_id=$2 AND object_generation=$3::numeric AND erasure_generation=$4::numeric AND legal_hold_version=$5::numeric
 AND manifest_digest IS NULL AND object_ref_digest=$6 AND snapshot_digest=$7 AND privacy_epoch=$8::numeric
 AND reservation_claim_id=$9 AND reserved_at=$10 AND started_at>=reserved_at AND started_at<$11
 AND coalesce(evidence,'')=$12 AND ((observed_at IS NULL AND $12='') OR (observed_at>=started_at AND $12<>''))),false)
FROM identity.privacy_export_erasure_attempts WHERE operation_id=$1`,
			string(request.OperationID), string(key.ExportID), strconv.FormatUint(version, 10), strconv.FormatUint(request.Generation, 10), strconv.FormatUint(hold, 10),
			request.ObjectReferenceDigest[:], snapshot.Digest[:], strconv.FormatUint(snapshot.PrivacyEpoch, 10), string(claim), reserved.ReservedAt, request.Deadline, evidence).Scan(&count, &exact); err != nil || count != 1 || !exact {
			t.Fatal("provider did not observe one committed attempt with exact NULL manifest and original reservation evidence", err)
		}
	}
	storage.beforeDelete = func() { assertCommittedAttempt("erasure-outcome-unknown", "") }
	storage.beforeObserve = func() { assertCommittedAttempt("erasure-outcome-unknown", "") }
	consumer, err := NewPrivacyExportErasureConsumer(store, storage)
	if err != nil {
		t.Fatal("configure simulated unsealed erasure provider", err)
	}
	otherClaim, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("substituted reservation claim entropy", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*identity.ExportErasureRequest)
	}{
		{"reservation claim", func(r *identity.ExportErasureRequest) { r.ReservationClaimID = otherClaim }},
		{"snapshot", func(r *identity.ExportErasureRequest) { r.SnapshotDigest[0] ^= 1 }},
		{"invented sealed custody", func(r *identity.ExportErasureRequest) {
			r.Custody = identity.ExportErasureSealedArchive
			r.ManifestDigest[0] = 1
		}},
	} {
		t.Run("unsealed erasure rejects substituted "+variant.name, func(t *testing.T) {
			changed := request
			variant.change(&changed)
			if changed.Validate() != nil {
				t.Fatal("substitution must be structurally valid but lack original custody")
			}
			for _, call := range []func(context.Context, identity.ExportErasureRequest) (identity.ExportErasureResult, error){
				consumer.ApplyExportErasure, consumer.ExportErasureStatus, consumer.ReconcileExportErasure,
			} {
				if out, err := call(ctx, changed); err == nil || out != (identity.ExportErasureResult{}) || storage.deletes != 0 || storage.observations != 0 {
					t.Fatal("substituted unsealed custody reached storage or disclosed an erasure outcome", err)
				}
			}
		})
	}
	unknown := pending
	unknown.State = identity.ExportErasureOutcomeUnknown
	if out, err := consumer.ApplyExportErasure(ctx, request); err != nil || out != unknown || storage.deletes != 1 || storage.observations != 0 {
		t.Fatal("lost simulated delete acknowledgement did not retain the exact unknown attempt", err)
	}
	if out, err := consumer.ApplyExportErasure(ctx, request); err != nil || out != unknown || storage.deletes != 1 || storage.observations != 0 {
		t.Fatal("unsealed unknown replay sent another delete", err)
	}
	if out, err := consumer.ExportErasureStatus(ctx, request); err != nil || out != unknown || storage.deletes != 1 || storage.observations != 0 {
		t.Fatal("unsealed status lost durable uncertainty or contacted storage", err)
	}
	assertPublicStatus(identity.PrivacyExportErasureOutcomeUnknown, true)
	if out, err := consumer.ReconcileExportErasure(ctx, request); err != nil || out != unknown || storage.deletes != 1 || storage.observations != 1 {
		t.Fatal("unproved simulated absence incorrectly erased the unsealed reservation", err)
	}
	assertPublicStatus(identity.PrivacyExportErasureOutcomeUnknown, true)
	storage.absent = true
	erased := pending
	erased.State = identity.ExportErasureErased
	if out, err := consumer.ReconcileExportErasure(ctx, request); err != nil || out != erased || storage.deletes != 1 || storage.observations != 2 {
		t.Fatal("authoritative simulated absence did not settle the exact unsealed operation", err)
	}
	assertCommittedAttempt("erased", "confirmed-absent")
	assertPublicStatus(identity.PrivacyExportErasureErased, false)
	for _, call := range []func(context.Context, identity.ExportErasureRequest) (identity.ExportErasureResult, error){
		consumer.ApplyExportErasure, consumer.ExportErasureStatus, consumer.ReconcileExportErasure,
	} {
		if out, err := call(ctx, request); err != nil || out != erased || storage.deletes != 1 || storage.observations != 2 {
			t.Fatal("settled unsealed replay changed the operation or repeated an external effect", err)
		}
	}
	if replayed, result, err := store.ReadScheduledExportErasure(ctx, key, version); err != nil || replayed != request || result != erased {
		t.Fatal("settled scheduled replay lost exact original unsealed custody", err)
	}
}
