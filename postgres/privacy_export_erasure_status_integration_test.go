//go:build integration

package postgres

import (
	"context"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Compose with the original authenticated stale-publication case. These reads
// prove scheduled custody only, not a storage effect or completed erasure.
func checkScheduledExportErasureStatus(t *testing.T, ctx context.Context, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, seal PrivacyExportWorkerObjectSealRecord, publication PrivacyExportWorkerPublicationRecord) {
	t.Helper()
	original, ok := lease.Record()
	key, objectGeneration := original.Job, original.Generation
	if !ok || publication.State != "erasure-pending" || publication.ErasureOperationID == "" || publication.ErasureGeneration != 1 ||
		seal.Reservation.Job != key || seal.Reservation.Generation != objectGeneration {
		t.Fatal("erasure status fixture requires the exact original seal and committed pending publication")
	}
	snapshot := original.Snapshot.Record()
	var epochText, holdText, operation, generationText, reason, state string
	var deadline time.Time
	if err := store.pool.Raw().QueryRow(ctx, `SELECT privacy_epoch::text,erasure_legal_hold_version::text,
erasure_operation_id,erasure_generation::text,erasure_reason,erasure_deadline,status
FROM identity.privacy_export_objects WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3
AND worker_generation=$4::numeric AND object_id=$5`, string(key.TenantID), string(key.UserID), string(key.ExportID),
		strconv.FormatUint(objectGeneration, 10), string(seal.Reservation.ObjectID)).Scan(
		&epochText, &holdText, &operation, &generationText, &reason, &deadline, &state); err != nil {
		t.Fatal("read independently committed scheduled erasure metadata", err)
	}
	epoch, epochErr := strconv.ParseUint(epochText, 10, 64)
	hold, holdErr := strconv.ParseUint(holdText, 10, 64)
	if epochErr != nil || holdErr != nil || epoch != snapshot.PrivacyEpoch || hold == 0 || state != "erasure-pending" ||
		operation != string(publication.ErasureOperationID) || generationText != strconv.FormatUint(publication.ErasureGeneration, 10) ||
		reason != string(identity.ExportErasureAuthorityChanged) {
		t.Fatal("scheduled row lost original operation, generation, authority-change reason or captured fences", epochErr, holdErr)
	}
	expectedRequest := identity.ExportErasureRequest{
		Version: 1, TenantID: key.TenantID, SubjectID: key.UserID, ExportID: key.ExportID,
		PrivacyEpoch: epoch, ObjectGeneration: objectGeneration, Custody: identity.ExportErasureSealedArchive,
		SnapshotDigest: snapshot.Digest, ReservationClaimID: identity.CommandID(original.ClaimID),
		ReservedAt: seal.Reservation.ReservedAt.UTC(), ManifestDigest: seal.ManifestDigest,
		ObjectReferenceDigest: seal.Reservation.ObjectReferenceDigest, OperationID: publication.ErasureOperationID,
		Generation: publication.ErasureGeneration, Reason: identity.ExportErasureAuthorityChanged,
		Deadline: deadline.UTC(), LegalHoldVersion: hold,
	}
	expectedResult := identity.ExportErasureResult{
		OperationID: publication.ErasureOperationID, Generation: publication.ErasureGeneration, State: identity.ExportErasurePending,
	}
	request, result, err := store.ReadScheduledExportErasure(ctx, key, objectGeneration)
	if err != nil || request.Validate() != nil || result != expectedResult {
		t.Fatal("native scheduled erasure read did not return the exact committed pending operation", err)
	}
	canonicalRequest := request
	canonicalRequest.Deadline = request.Deadline.UTC()
	canonicalRequest.ReservedAt = request.ReservedAt.UTC()
	if canonicalRequest != expectedRequest {
		t.Fatal("native scheduled request changed original reservation, seal or erasure metadata")
	}
	t.Run("exact scheduled status replay preserves pending custody", func(t *testing.T) {
		for range 3 {
			replayed, err := store.ExportErasureStatus(ctx, request)
			if err != nil || replayed != expectedResult {
				t.Fatal("status replay changed the original scheduled operation or implied erased bytes", err)
			}
		}
	})
	other, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("foreign erasure scope fixture entropy", err)
	}
	otherOperation, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("foreign erasure operation fixture entropy", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*identity.ExportErasureRequest)
	}{
		{"tenant", func(r *identity.ExportErasureRequest) { r.TenantID = identity.TenantID(other) }},
		{"subject", func(r *identity.ExportErasureRequest) { r.SubjectID = identity.UserID(other) }},
		{"export", func(r *identity.ExportErasureRequest) { r.ExportID = identity.PrivacyExportJobID(other) }},
		{"privacy epoch", func(r *identity.ExportErasureRequest) { r.PrivacyEpoch++ }},
		{"object generation", func(r *identity.ExportErasureRequest) { r.ObjectGeneration++ }},
		{"custody variant", func(r *identity.ExportErasureRequest) {
			r.Custody = identity.ExportErasureStagingReservation
			r.ManifestDigest = [32]byte{}
		}},
		{"snapshot digest", func(r *identity.ExportErasureRequest) { r.SnapshotDigest[0] ^= 1 }},
		{"reservation claim", func(r *identity.ExportErasureRequest) { r.ReservationClaimID = otherOperation }},
		{"reservation time", func(r *identity.ExportErasureRequest) { r.ReservedAt = r.ReservedAt.Add(time.Microsecond) }},
		{"sealed manifest digest", func(r *identity.ExportErasureRequest) { r.ManifestDigest[0] ^= 1 }},
		{"opaque object reference digest", func(r *identity.ExportErasureRequest) { r.ObjectReferenceDigest[0] ^= 1 }},
		{"erasure operation", func(r *identity.ExportErasureRequest) { r.OperationID = otherOperation }},
		{"erasure generation", func(r *identity.ExportErasureRequest) { r.Generation++ }},
		{"reason", func(r *identity.ExportErasureRequest) { r.Reason = identity.ExportErasureLifetimeExpired }},
		{"deadline", func(r *identity.ExportErasureRequest) { r.Deadline = r.Deadline.Add(time.Microsecond) }},
		{"legal hold version", func(r *identity.ExportErasureRequest) { r.LegalHoldVersion++ }},
	} {
		t.Run("status denies substituted "+variant.name, func(t *testing.T) {
			changed := request
			variant.change(&changed)
			if changed.Validate() != nil || changed == request {
				t.Fatal("substitution fixture must remain a different structurally valid request")
			}
			denied, err := store.ExportErasureStatus(ctx, changed)
			if err == nil || denied != (identity.ExportErasureResult{}) {
				t.Fatal("substituted scheduled request returned known erasure custody", err)
			}
		})
	}
	for _, variant := range []struct {
		name       string
		key        PrivacyExportWorkerJobKey
		generation uint64
	}{
		{"tenant", PrivacyExportWorkerJobKey{TenantID: identity.TenantID(other), UserID: key.UserID, ExportID: key.ExportID}, objectGeneration},
		{"subject", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: identity.UserID(other), ExportID: key.ExportID}, objectGeneration},
		{"export", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: key.UserID, ExportID: identity.PrivacyExportJobID(other)}, objectGeneration},
		{"object generation", key, objectGeneration + 1},
	} {
		t.Run("scheduled reader denies substituted "+variant.name, func(t *testing.T) {
			deniedRequest, deniedResult, err := store.ReadScheduledExportErasure(ctx, variant.key, variant.generation)
			if err == nil || deniedRequest != (identity.ExportErasureRequest{}) || deniedResult != (identity.ExportErasureResult{}) {
				t.Fatal("foreign scheduled selector returned request metadata or known custody", err)
			}
		})
	}
	replayedRequest, replayedResult, err := store.ReadScheduledExportErasure(ctx, key, objectGeneration)
	if err != nil || replayedRequest != request || replayedResult != expectedResult {
		t.Fatal("denied substitutions changed the original scheduled row or its observed outcome", err)
	}
}
