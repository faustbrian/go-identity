package identity

import (
	"context"
	"fmt"
	"io"
	"time"
)

// ExportErasureReason identifies why the primary stopped offering an archive.
type ExportErasureReason string

const (
	ExportErasureAuthorityChanged ExportErasureReason = "authority-changed"
	ExportErasureLifetimeExpired  ExportErasureReason = "lifetime-expired"
	ExportErasureJobTerminated    ExportErasureReason = "job-terminated"
	ExportErasureLosingGeneration ExportErasureReason = "losing-generation"
	ExportErasureLegalHold        ExportErasureReason = "legal-hold"
)

// ExportErasureCustody identifies the retained evidence for the original object.
type ExportErasureCustody string

const (
	// ExportErasureStagingReservation has original reservation custody only.
	ExportErasureStagingReservation ExportErasureCustody = "staging-reservation"
	// ExportErasureSealedArchive has both original reservation and real seal custody.
	ExportErasureSealedArchive ExportErasureCustody = "sealed-archive"
)

// ExportErasureRequest binds one pre-existing scheduled erasure of the
// original staging reservation or sealed archive. ManifestDigest is zero
// only for the unsealed reservation. It contains no raw object key.
// Validation is structural only. Callers must recheck the original primary
// request, current hold and effect custody before contacting storage. A
// request never authorizes a deletion.
type ExportErasureRequest struct {
	Version               uint32
	TenantID              TenantID
	SubjectID             UserID
	ExportID              PrivacyExportJobID
	PrivacyEpoch          uint64
	ObjectGeneration      uint64
	Custody               ExportErasureCustody
	SnapshotDigest        [32]byte
	ReservationClaimID    CommandID
	ReservedAt            time.Time
	ManifestDigest        [32]byte
	ObjectReferenceDigest [32]byte
	OperationID           CommandID
	Generation            uint64
	Reason                ExportErasureReason
	Deadline              time.Time
	LegalHoldVersion      uint64
}

// Validate checks the original operation and its closed custody shape. It does
// not prove either record on the primary or establish current legal-hold state.
func (r ExportErasureRequest) Validate() error {
	_, tenantErr := ParseSubjectID(string(r.TenantID))
	_, subjectErr := ParseSubjectID(string(r.SubjectID))
	_, exportErr := ParsePrivacyExportJobID(string(r.ExportID))
	_, operationErr := ParseCommandID(string(r.OperationID))
	_, reservationClaimErr := ParseCommandID(string(r.ReservationClaimID))
	invalid := InvalidInputError{Field: "export_erasure_request"}
	if r.Version != 1 || tenantErr != nil || subjectErr != nil || exportErr != nil || operationErr != nil || reservationClaimErr != nil ||
		r.PrivacyEpoch == 0 || r.ObjectGeneration == 0 || r.SnapshotDigest == ([32]byte{}) || r.ObjectReferenceDigest == ([32]byte{}) || r.Generation == 0 || r.LegalHoldVersion == 0 ||
		!validExportErasureTime(r.ReservedAt) || !validExportErasureTime(r.Deadline) || !r.Deadline.After(r.ReservedAt) {
		return invalid
	}
	switch r.Custody {
	case ExportErasureStagingReservation:
		if r.ManifestDigest != ([32]byte{}) {
			return invalid
		}
	case ExportErasureSealedArchive:
		if r.ManifestDigest == ([32]byte{}) {
			return invalid
		}
	default:
		return invalid
	}
	switch r.Reason {
	case ExportErasureAuthorityChanged, ExportErasureLifetimeExpired, ExportErasureJobTerminated, ExportErasureLosingGeneration, ExportErasureLegalHold:
		return nil
	default:
		return invalid
	}
}

func validExportErasureTime(t time.Time) bool {
	year := t.UTC().Year()
	return !t.IsZero() && year >= 1 && year <= 9999 && t.Nanosecond()%1000 == 0
}

func (ExportErasureRequest) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "identity.ExportErasureRequest(redacted)")
}

func (ExportErasureRequest) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "export_erasure_request"}
}

// ExportErasureState describes the original generation, never download state.
type ExportErasureState string

const (
	ExportErasureErased            ExportErasureState = "erased"
	ExportErasurePending           ExportErasureState = "pending"
	ExportErasureOutcomeUnknown    ExportErasureState = "outcome-unknown"
	ExportErasureRetainedUnderHold ExportErasureState = "retained-under-hold"
)

// ExportErasureResult contains only durable outcome and operation correlation.
// Pending, unknown and retained under hold do not establish physical erasure.
type ExportErasureResult struct {
	OperationID CommandID
	Generation  uint64
	State       ExportErasureState
}

// ExportErasureConsumer is the native worker-facing lifecycle boundary.
// Each operation must use the same validated request. Status does not contact
// storage; reconcile checks evidence without reissuing a destructive operation.
type ExportErasureConsumer interface {
	ApplyExportErasure(context.Context, ExportErasureRequest) (ExportErasureResult, error)
	ExportErasureStatus(context.Context, ExportErasureRequest) (ExportErasureResult, error)
	ReconcileExportErasure(context.Context, ExportErasureRequest) (ExportErasureResult, error)
}
