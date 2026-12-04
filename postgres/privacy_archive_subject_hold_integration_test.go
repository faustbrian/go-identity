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
	"github.com/jackc/pgx/v5"
)

// Reuse a genuinely published native archive. This tests the borrowed primary
// primitive, not an authenticated hold writer or a storage-side hold effect.
func provePrivacyArchiveSubjectHoldTransition(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease) {
	t.Helper()
	leased, valid := lease.Record()
	if !valid {
		t.Fatal("subject hold requires the original native worker lease")
	}
	key := leased.Job
	type queryOwner interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}
	readState := func(t *testing.T, q queryOwner) privacyArchiveHoldState {
		t.Helper()
		var found privacyArchiveHoldState
		if err := q.QueryRow(ctx, `SELECT legal_hold,legal_hold_version,privacy_epoch FROM identity.users
WHERE tenant_id=$1 AND user_id=$2`, string(key.TenantID), string(key.UserID)).Scan(&found.held, &found.version, &found.privacyEpoch); err != nil {
			t.Fatal("read exact archive subject hold state", err)
		}
		return found
	}
	readCustody := func(t *testing.T) [3]string {
		t.Helper()
		var found [3]string
		if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(u)::text,to_jsonb(j)::text,to_jsonb(o)::text
FROM identity.users u JOIN identity.privacy_export_jobs j USING(tenant_id,user_id)
JOIN identity.privacy_export_objects o USING(tenant_id,user_id,export_id)
WHERE j.export_id=$1 AND j.tenant_id=$2 AND j.user_id=$3 AND o.worker_generation=$4::numeric`,
			string(key.ExportID), string(key.TenantID), string(key.UserID), strconv.FormatUint(leased.Generation, 10)).Scan(&found[0], &found[1], &found[2]); err != nil {
			t.Fatal("read original subject and real publication custody", err)
		}
		return found
	}
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("borrow subject-hold primary transaction", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = tx.Rollback(cleanup)
		})
		return tx
	}
	checkReady := func(t *testing.T, tx pgx.Tx, want bool) {
		t.Helper()
		ready, err := readReadyPrivacyDownloadArtifact(ctx, tx, store.config.EvidenceKeys, key, leased.Generation)
		if want {
			if err != nil || !ready.snapshot.Valid() || !ready.manifest.Valid() || ready.snapshot.Record().Digest != leased.Snapshot.Record().Digest || ready.generation != leased.Generation {
				t.Fatal("genuine original publication is not selectable", err)
			}
			return
		}
		if err == nil || !reflect.DeepEqual(ready, readyPrivacyDownloadArtifact{}) {
			t.Fatal("subject hold or its released epoch disclosed ready archive authority", err)
		}
	}
	checkCommittedReady := func(t *testing.T, want bool) {
		t.Helper()
		tx := begin(t)
		checkReady(t, tx, want)
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal("release native ready-selection locks", err)
		}
	}
	original := readState(t, pool.Raw())
	if original.held || original.version == 0 || original.privacyEpoch == 0 || original.version > ^uint64(0)-2 || original.privacyEpoch == ^uint64(0) {
		t.Fatal("subject hold fixture requires an unheld identity with available version and epoch successors")
	}
	originalCustody := readCustody(t)
	checkCommittedReady(t, true)
	heldState := privacyArchiveHoldState{held: true, version: original.version + 1, privacyEpoch: original.privacyEpoch + 1}
	releasedState := privacyArchiveHoldState{held: false, version: original.version + 2, privacyEpoch: original.privacyEpoch + 1}
	// Restore only this known fixture sequence. No job/object state is reset,
	// and an unrelated subject mutation cannot be overwritten by cleanup.
	restore := func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var current privacyArchiveHoldState
		if err := pool.Raw().QueryRow(cleanup, `SELECT legal_hold,legal_hold_version,privacy_epoch FROM identity.users
WHERE tenant_id=$1 AND user_id=$2`, string(key.TenantID), string(key.UserID)).Scan(&current.held, &current.version, &current.privacyEpoch); err != nil {
			t.Error("inspect exact fixture hold before restoration", err)
			return
		}
		if current == original {
			return
		}
		if current != heldState && current != releasedState {
			t.Error("subject hold cleanup refused to replace an unrelated version or epoch")
			return
		}
		tag, err := pool.Raw().Exec(cleanup, `UPDATE identity.users AS u SET legal_hold=$3,legal_hold_version=$4::numeric,privacy_epoch=$5::numeric
WHERE tenant_id=$1 AND user_id=$2 AND legal_hold=$6 AND legal_hold_version=$7::numeric AND privacy_epoch=$8::numeric
AND (to_jsonb(u)-ARRAY['legal_hold','legal_hold_version','privacy_epoch'])=($9::jsonb-ARRAY['legal_hold','legal_hold_version','privacy_epoch'])`,
			string(key.TenantID), string(key.UserID), original.held, strconv.FormatUint(original.version, 10), strconv.FormatUint(original.privacyEpoch, 10),
			current.held, strconv.FormatUint(current.version, 10), strconv.FormatUint(current.privacyEpoch, 10), originalCustody[0])
		if err != nil || tag.RowsAffected() != 1 {
			t.Error("restore only the fixture's exact original hold version and privacy epoch", err)
		}
	}
	t.Cleanup(restore)
	deny := func(t *testing.T, tenant identity.TenantID, subject identity.UserID, version uint64, held bool) {
		t.Helper()
		before := readCustody(t)
		tx := begin(t)
		result, err := applyPrivacyArchiveHold(ctx, tx, tenant, subject, version, held)
		if err == nil || result != (privacyArchiveHoldState{}) {
			t.Fatal("ineligible subject hold returned a transition", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal("roll back denied subject hold", err)
		}
		if readCustody(t) != before {
			t.Fatal("denied subject hold changed committed user or archive custody")
		}
	}
	other, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("foreign subject-hold scope entropy", err)
	}
	for _, variant := range []struct {
		name    string
		tenant  identity.TenantID
		subject identity.UserID
		version uint64
		held    bool
	}{
		{"same unheld state", key.TenantID, key.UserID, original.version, false},
		{"zero version", key.TenantID, key.UserID, 0, true},
		{"future version", key.TenantID, key.UserID, original.version + 1, true},
		{"foreign tenant", identity.TenantID(other), key.UserID, original.version, true},
		{"foreign subject", key.TenantID, identity.UserID(other), original.version, true},
	} {
		t.Run("subject hold denies "+variant.name, func(t *testing.T) {
			deny(t, variant.tenant, variant.subject, variant.version, variant.held)
		})
	}
	t.Run("rolled-back placement is not durable", func(t *testing.T) {
		tx := begin(t)
		placed, err := applyPrivacyArchiveHold(ctx, tx, key.TenantID, key.UserID, original.version, true)
		if err != nil || placed != heldState || readState(t, tx) != heldState {
			t.Fatal("borrowed placement did not advance exactly one hold version and privacy epoch", err)
		}
		checkReady(t, tx, false)
		if readCustody(t) != originalCustody {
			t.Fatal("borrowed placement escaped its caller-owned transaction")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal("roll back successful borrowed placement", err)
		}
		if readCustody(t) != originalCustody {
			t.Fatal("rolled-back placement became durable")
		}
		checkCommittedReady(t, true)
	})
	t.Run("borrowed Work placement holds the current archive atomically", func(t *testing.T) {
		tx := begin(t)
		ready, err := readReadyPrivacyDownloadArtifact(ctx, tx, store.config.EvidenceKeys, key, leased.Generation)
		if err != nil || !ready.manifest.Valid() || ready.generation != leased.Generation {
			t.Fatal("Work hold requires the genuinely current ready archive", err)
		}
		placed, err := applyPrivacyArchiveHoldForWork(ctx, tx, key.TenantID, key.UserID, original.version, true, store.config.EvidenceKeys)
		if err != nil || placed != heldState || readState(t, tx) != heldState {
			t.Fatal("borrowed Work hold did not advance the exact subject fence", err)
		}
		status, err := store.readPrivacyExportStatus(ctx, tx, key)
		if err != nil || status.Validate() != nil || status.ExportID != key.ExportID || status.Version != leased.Generation ||
			status.Status != identity.PrivacyExportCancelled || status.ObjectState != "retained-encrypted-under-hold" ||
			status.ErasureStatus != identity.PrivacyExportErasureRetainedUnderHold || status.ErasureOperation == nil ||
			status.ErasureOperation.Generation != 1 || status.ErasureOperation.ReconciliationRequired {
			t.Fatal("same Work did not deny and retain its original current publication", err)
		}
		operation := status.ErasureOperation.OperationID
		if operation == identity.CommandID(key.ExportID) || operation == identity.CommandID(leased.ClaimID) ||
			operation == identity.CommandID(ready.object) || operation == leased.Snapshot.Record().CommandID {
			t.Fatal("Work hold reused an admission, worker or object identity for erasure")
		}
		scheduled, err := store.readScheduledExportErasure(ctx, tx, key, leased.Generation)
		request := scheduled.request
		if err != nil || request.Validate() != nil || scheduled.objectID != ready.object ||
			request.TenantID != key.TenantID || request.SubjectID != key.UserID || request.ExportID != key.ExportID ||
			request.ObjectGeneration != leased.Generation || request.Custody != identity.ExportErasureSealedArchive ||
			request.PrivacyEpoch != original.privacyEpoch || request.SnapshotDigest != leased.Snapshot.Record().Digest ||
			request.ReservationClaimID != identity.CommandID(leased.ClaimID) || request.ManifestDigest != ready.manifest.Record().Digest ||
			request.ObjectReferenceDigest != ready.manifest.Record().ObjectReferenceDigest ||
			request.OperationID != operation || request.Generation != status.ErasureOperation.Generation ||
			request.LegalHoldVersion != heldState.version || request.Reason != identity.ExportErasureLegalHold ||
			scheduled.result != (identity.ExportErasureResult{OperationID: operation, Generation: 1, State: identity.ExportErasureRetainedUnderHold}) {
			t.Fatal("Work hold lost original sealed custody or changed its stable held operation", err)
		}
		checkReady(t, tx, false)
		if readCustody(t) != originalCustody {
			t.Fatal("Work hold escaped its borrowed transaction before caller commit")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal("roll back borrowed Work hold and archive scheduling together", err)
		}
		if readCustody(t) != originalCustody {
			t.Fatal("rolled-back Work hold left a user fence, job denial or held object durable")
		}
		checkCommittedReady(t, true)
	})
	place := begin(t)
	placed, err := applyPrivacyArchiveHold(ctx, place, key.TenantID, key.UserID, original.version, true)
	if err != nil || placed != heldState || readState(t, place) != heldState {
		t.Fatal("native placement did not fence the original subject", err)
	}
	if err := place.Commit(ctx); err != nil {
		t.Fatal("commit caller-owned hold placement", err)
	}
	checkCommittedReady(t, false)
	t.Run("same held state cannot increment again", func(t *testing.T) {
		deny(t, key.TenantID, key.UserID, heldState.version, true)
	})
	t.Run("stale release cannot clear the hold", func(t *testing.T) {
		deny(t, key.TenantID, key.UserID, original.version, false)
	})
	release := begin(t)
	released, err := applyPrivacyArchiveHold(ctx, release, key.TenantID, key.UserID, heldState.version, false)
	if err != nil || released != releasedState || readState(t, release) != releasedState {
		t.Fatal("release changed the fenced privacy epoch or skipped its hold-version successor", err)
	}
	checkReady(t, release, false)
	if err := release.Commit(ctx); err != nil {
		t.Fatal("commit caller-owned hold release", err)
	}
	checkCommittedReady(t, false)
	t.Run("same released state cannot increment again", func(t *testing.T) {
		deny(t, key.TenantID, key.UserID, releasedState.version, false)
	})
	after := readCustody(t)
	if readState(t, pool.Raw()) != releasedState || after[1] != originalCustody[1] || after[2] != originalCustody[2] {
		t.Fatal("hold fencing changed the original job/object instead of preserving denied publication custody")
	}
	restore()
	if readCustody(t) != originalCustody {
		t.Fatal("subject hold fixture did not restore exact original custody for publication siblings")
	}
	checkCommittedReady(t, true)
}
