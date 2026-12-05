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

// Reuse the real native admission, retained seal and cancellation fixture.
// Discovery and initial-fence confirmation never contact a storage owner.
func proveAnonymizedExportErasureDiscovery(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, scope UserAnonymizeExportScope, key PrivacyExportWorkerJobKey, generation uint64, held bool) {
	t.Helper()
	request, result, err := store.ReadScheduledExportErasure(ctx, key, generation)
	if err != nil {
		t.Fatal("read independently authenticated scheduled custody", err)
	}
	want := []UserAnonymizeExportErasure{{Request: request, Result: result}}
	assertDiscovery := func(t *testing.T, expected []UserAnonymizeExportErasure) {
		t.Helper()
		got, err := store.ReadAnonymizedExportErasures(ctx, scope, key.ExportID)
		if err != nil || !reflect.DeepEqual(got, expected) {
			t.Fatal("discovery changed original scheduled request or outcome", err)
		}
	}
	assertDiscovery(t, want)
	if err := store.ConfirmInitialAnonymizedArchiveErasure(ctx, scope, request); (err != nil) != held {
		t.Fatal("initial-fence eligibility did not distinguish original unheld pending custody from retention", err)
	}
	other, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		name string
		edit func(*UserAnonymizeExportScope)
	}{
		{"generation", func(s *UserAnonymizeExportScope) { s.Generation++ }},
		{"cascade", func(s *UserAnonymizeExportScope) { s.CascadeID = identity.CascadeID(other) }},
		{"tenant", func(s *UserAnonymizeExportScope) { s.TenantID = identity.TenantID(other) }},
		{"subject", func(s *UserAnonymizeExportScope) { s.UserID = identity.UserID(other) }},
	} {
		t.Run("erasure discovery rejects wrong "+variant.name, func(t *testing.T) {
			selected := scope
			variant.edit(&selected)
			if got, err := store.ReadAnonymizedExportErasures(ctx, selected, key.ExportID); err == nil || len(got) != 0 {
				t.Fatal("foreign or stale native scope disclosed erasure metadata", err)
			}
			if err := store.ConfirmInitialAnonymizedArchiveErasure(ctx, selected, request); err == nil {
				t.Fatal("foreign or stale native scope confirmed an initial fence")
			}
		})
	}
	t.Run("erasure discovery rejects foreign export", func(t *testing.T) {
		if got, err := store.ReadAnonymizedExportErasures(ctx, scope, identity.PrivacyExportJobID(other)); err == nil || len(got) != 0 {
			t.Fatal("foreign export returned empty success or erasure metadata", err)
		}
	})
	t.Run("changed current privacy fence rejects historical discovery", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`,
			string(scope.TenantID), string(scope.UserID)); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET privacy_epoch=privacy_epoch-1 WHERE tenant_id=$1 AND user_id=$2`,
				string(scope.TenantID), string(scope.UserID)); err != nil {
				t.Error("restore disposable current privacy fence", err)
			}
		}()
		if got, err := store.ReadAnonymizedExportErasures(ctx, scope, key.ExportID); err == nil || len(got) != 0 {
			t.Fatal("stale current primary disclosed historical custody", err)
		}
		if err := store.ConfirmInitialAnonymizedArchiveErasure(ctx, scope, request); err == nil {
			t.Fatal("stale current primary confirmed a local fence")
		}
	})
	if held {
		return
	}
	for _, variant := range []struct {
		name string
		edit func(*identity.ExportErasureRequest)
	}{
		{"manifest", func(r *identity.ExportErasureRequest) { r.ManifestDigest[0] ^= 1 }},
		{"object reference", func(r *identity.ExportErasureRequest) { r.ObjectReferenceDigest[0] ^= 1 }},
		{"reservation claim", func(r *identity.ExportErasureRequest) { r.ReservationClaimID = identity.CommandID(other) }},
		{"deadline", func(r *identity.ExportErasureRequest) { r.Deadline = r.Deadline.Add(time.Microsecond) }},
		{"hold version", func(r *identity.ExportErasureRequest) { r.LegalHoldVersion++ }},
	} {
		t.Run("initial anonymized fence rejects substituted "+variant.name, func(t *testing.T) {
			selected := request
			variant.edit(&selected)
			if err := store.ConfirmInitialAnonymizedArchiveErasure(ctx, scope, selected); err == nil {
				t.Fatal("substituted custody confirmed initial local fence")
			}
		})
	}
	t.Run("initial anonymized fence rejects an expired native send window", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_objects SET erasure_deadline=clock_timestamp()
WHERE export_id=$1 AND worker_generation=$2::numeric`, string(key.ExportID), strconv.FormatUint(generation, 10)); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_objects SET erasure_deadline=$3
WHERE export_id=$1 AND worker_generation=$2::numeric`, string(key.ExportID), strconv.FormatUint(generation, 10), request.Deadline); err != nil {
				t.Error("restore original send deadline", err)
			}
		}()
		selected, pending, err := store.ReadScheduledExportErasure(ctx, key, generation)
		if err != nil || pending != result || !selected.Deadline.Before(request.Deadline) {
			t.Fatal("expired send-window fixture lost original pending custody", err)
		}
		if err := store.ConfirmInitialAnonymizedArchiveErasure(ctx, scope, selected); err == nil {
			t.Fatal("expired native send deadline confirmed an initial fence")
		}
	})
	t.Run("initial anonymized fence rejects an established attempt and discovery retains unknown", func(t *testing.T) {
		var now time.Time
		if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, armExportErasureAttemptSQL, append(exportErasureAttemptFence(request).arguments(), now)...); err != nil {
			t.Fatal("retain exact original attempt", err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.privacy_export_erasure_attempts WHERE operation_id=$1`, string(request.OperationID)); err != nil {
				t.Error("remove exact disposable attempt", err)
			}
		}()
		if err := store.ConfirmInitialAnonymizedArchiveErasure(ctx, scope, request); err == nil {
			t.Fatal("existing pending attempt initialized local fence")
		}
		args := exportErasureObjectArguments(scheduledExportErasure{request: request})
		// The exact native object locator is retained privately; read it only
		// for this disposable state transition, never expose it in discovery.
		var object string
		if err := pool.Raw().QueryRow(ctx, `SELECT object_id FROM identity.privacy_export_objects WHERE export_id=$1 AND worker_generation=$2::numeric`,
			string(key.ExportID), strconv.FormatUint(generation, 10)).Scan(&object); err != nil {
			t.Fatal(err)
		}
		args[4] = object
		if _, err := pool.Raw().Exec(ctx, moveExportErasureStateSQL, append(args, "erasure-pending", "erasure-outcome-unknown")...); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, moveExportErasureStateSQL, append(args, "erasure-outcome-unknown", "erasure-pending")...); err != nil {
				t.Error("restore exact disposable outcome", err)
			}
		}()
		unknown := result
		unknown.State = identity.ExportErasureOutcomeUnknown
		assertDiscovery(t, []UserAnonymizeExportErasure{{Request: request, Result: unknown}})
		if err := store.ConfirmInitialAnonymizedArchiveErasure(ctx, scope, request); err == nil {
			t.Fatal("unknown attempt initialized local fence")
		}
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.privacy_export_erasure_attempts WHERE operation_id=$1`, string(request.OperationID)); err != nil {
			t.Fatal(err)
		}
		if got, err := store.ReadAnonymizedExportErasures(ctx, scope, key.ExportID); err == nil || len(got) != 0 {
			t.Fatal("unknown outcome without its exact original attempt returned custody", err)
		}
	})
	assertDiscovery(t, want)
}

func proveAnonymizedExportMultipleGenerations(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, seal PrivacyExportWorkerObjectSeal, _ identity.PrivacyExportSealedManifestRecordV1) {
	t.Helper()
	original, ok := lease.Record()
	sealed, hasSeal := seal.Record()
	if !ok || !hasSeal || original.Generation >= privacyExportCancellationGenerationLimit {
		t.Fatal("multiple-generation witness requires original native custody")
	}
	key := original.Job
	successor := original
	successor.Generation++
	var err error
	successor.ClaimID, err = NewPrivacyExportWorkerClaimID()
	if err != nil {
		t.Fatal(err)
	}
	// This fixture changes only the parent incarnation, as the native losing-
	// generation witness does. ReserveObject then commits a real independent
	// staging reservation; this does not assert production takeover support.
	tag, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs SET worker_generation=$4::numeric,worker_claim_id=$5
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND status='running' AND worker_generation=$6::numeric`,
		string(key.TenantID), string(key.UserID), string(key.ExportID), strconv.FormatUint(successor.Generation, 10), string(successor.ClaimID), strconv.FormatUint(original.Generation, 10))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("advance only the disposable parent incarnation", err)
	}
	id, err := NewPrivacyExportWorkerObjectID()
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := store.ReserveObject(ctx, PrivacyExportWorkerLease{value: successor}, id)
	reserved, hasReservation := reservation.Record()
	if err != nil || !hasReservation || reserved.Generation != successor.Generation || reserved.ObjectID == sealed.Reservation.ObjectID {
		t.Fatal("commit independent native successor reservation", err)
	}
	pending := admitAnonymizeForExportFixture(t, ctx, pool, key)
	scope := UserAnonymizeExportScope{TenantID: key.TenantID, UserID: key.UserID, CascadeID: pending.CascadeID, Generation: pending.Generation}
	if _, err := store.ScheduleAnonymizedExportBatch(ctx, scope, 0, 1); err != nil {
		t.Fatal(err)
	}
	got, err := store.ReadAnonymizedExportErasures(ctx, scope, key.ExportID)
	if err != nil || len(got) != 2 {
		t.Fatal("discovery omitted an original scheduled object generation", err)
	}
	for i, generation := range []uint64{original.Generation, successor.Generation} {
		request, result, err := store.ReadScheduledExportErasure(ctx, key, generation)
		if err != nil || !sameExportErasureRequest(got[i].Request, request) || got[i].Result != result || result.State != identity.ExportErasurePending {
			t.Fatal("ascending discovery substituted per-generation original request or result", err)
		}
		if err := store.ConfirmInitialAnonymizedArchiveErasure(ctx, scope, request); err != nil {
			t.Fatal("native sealed or staging custody cannot initialize its original unheld local fence", err)
		}
	}
	if got[0].Request.Custody != identity.ExportErasureSealedArchive || got[0].Request.ManifestDigest != sealed.ManifestDigest ||
		got[0].Request.ReservationClaimID != identity.CommandID(original.ClaimID) || got[0].Request.ObjectReferenceDigest != sealed.Reservation.ObjectReferenceDigest ||
		got[1].Request.Custody != identity.ExportErasureStagingReservation || got[1].Request.ManifestDigest != ([32]byte{}) ||
		got[1].Request.ReservationClaimID != identity.CommandID(successor.ClaimID) || got[1].Request.ObjectReferenceDigest != reserved.ObjectReferenceDigest {
		t.Fatal("multi-generation discovery mixed original seal and independent unsealed reservation custody")
	}
}
