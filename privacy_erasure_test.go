package identity

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestExportErasureRequestBindsOneScheduledNativeOperation(t *testing.T) {
	const tenant = TenantID("AAAAAAAAAAAAAAAAAAAAAQ")
	const subject = UserID("AAAAAAAAAAAAAAAAAAAAAg")
	original := ExportErasureRequest{
		Version: 1, TenantID: tenant, SubjectID: subject, ExportID: PrivacyExportJobID("AAAAAAAAAAAAAAAAAAAAAw"), PrivacyEpoch: 5, ObjectGeneration: 3,
		Custody: ExportErasureSealedArchive, SnapshotDigest: [32]byte{3}, ReservationClaimID: CommandID("AAAAAAAAAAAAAAAAAAAABQ"),
		ReservedAt: time.Date(2026, 12, 4, 16, 0, 0, 0, time.UTC), ManifestDigest: [32]byte{1}, ObjectReferenceDigest: [32]byte{2}, OperationID: CommandID("AAAAAAAAAAAAAAAAAAAABA"),
		Generation: 1, Reason: ExportErasureAuthorityChanged, Deadline: time.Date(2026, 12, 4, 17, 0, 0, 0, time.UTC), LegalHoldVersion: 2,
	}
	if err := original.Validate(); err != nil {
		t.Fatal("original sealed export erasure scope must validate", err)
	}
	staging := original
	staging.Custody = ExportErasureStagingReservation
	staging.ManifestDigest = [32]byte{}
	if err := staging.Validate(); err != nil {
		t.Fatal("original staging erasure must not require a fictitious seal", err)
	}
	if formatted := fmt.Sprintf("%+v", original); strings.Contains(formatted, string(tenant)) || strings.Contains(formatted, string(original.OperationID)) {
		t.Fatal("formatted erasure request displayed private selector metadata")
	}
	if _, err := json.Marshal(original); err == nil {
		t.Fatal("erasure request allowed accidental serialization")
	}
	for _, variant := range []struct {
		name   string
		change func(*ExportErasureRequest)
	}{
		{"unknown version", func(r *ExportErasureRequest) { r.Version++ }},
		{"zero tenant", func(r *ExportErasureRequest) { r.TenantID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"unknown subject", func(r *ExportErasureRequest) { r.SubjectID = "not-a-subject" }},
		{"missing export", func(r *ExportErasureRequest) { r.ExportID = "" }},
		{"zero epoch", func(r *ExportErasureRequest) { r.PrivacyEpoch = 0 }},
		{"zero object generation", func(r *ExportErasureRequest) { r.ObjectGeneration = 0 }},
		{"unknown custody", func(r *ExportErasureRequest) { r.Custody = "not-custody" }},
		{"missing reservation snapshot", func(r *ExportErasureRequest) { r.SnapshotDigest = [32]byte{} }},
		{"missing reservation claim", func(r *ExportErasureRequest) { r.ReservationClaimID = "" }},
		{"missing reservation time", func(r *ExportErasureRequest) { r.ReservedAt = time.Time{} }},
		{"sub-microsecond reservation time", func(r *ExportErasureRequest) { r.ReservedAt = r.ReservedAt.Add(time.Nanosecond) }},
		{"reservation not before deadline", func(r *ExportErasureRequest) { r.ReservedAt = r.Deadline }},
		{"staging with sealed manifest", func(r *ExportErasureRequest) { r.Custody = ExportErasureStagingReservation }},
		{"missing sealed manifest", func(r *ExportErasureRequest) { r.ManifestDigest = [32]byte{} }},
		{"missing object reference", func(r *ExportErasureRequest) { r.ObjectReferenceDigest = [32]byte{} }},
		{"missing operation", func(r *ExportErasureRequest) { r.OperationID = "" }},
		{"zero generation", func(r *ExportErasureRequest) { r.Generation = 0 }},
		{"unknown reason", func(r *ExportErasureRequest) { r.Reason = "not-a-reason" }},
		{"missing deadline", func(r *ExportErasureRequest) { r.Deadline = time.Time{} }},
		{"sub-microsecond deadline", func(r *ExportErasureRequest) { r.Deadline = r.Deadline.Add(time.Nanosecond) }},
		{"zero hold version", func(r *ExportErasureRequest) { r.LegalHoldVersion = 0 }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			bad := original
			variant.change(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatal("unbound erasure request was accepted")
			}
		})
	}
}
