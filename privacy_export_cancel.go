package identity

// PrivacyExportCancelRequest identifies one job incarnation. ExpectedVersion
// comes from its retained status. It is not a request key or proof of ownership.
type PrivacyExportCancelRequest struct {
	JobID           PrivacyExportJobID
	ExpectedVersion uint64
}

// Validate checks the request shape without establishing authority.
func (r PrivacyExportCancelRequest) Validate() error {
	if _, err := ParsePrivacyExportJobID(string(r.JobID)); err != nil || r.ExpectedVersion == 0 {
		return InvalidInputError{Field: "privacy_export_cancel_request"}
	}
	return nil
}

// PrivacyExportCancelResult describes durable download denial separately
// from object cleanup. When no object was ever reserved, ErasureStatus is
// not-required and ErasureOperation is nil. A pending operation never attests
// deletion. If several generations need cleanup, the projection identifies
// an unresolved operation before it can report all objects erased.
type PrivacyExportCancelResult struct {
	Status           PrivacyExportStatus
	ErasureStatus    PrivacyExportErasureStatus
	ErasureOperation *PrivacyExportErasureOperation
}

// Validate checks the redacted projection, not the underlying commit or effect.
func (r PrivacyExportCancelResult) Validate() error {
	switch r.Status {
	case PrivacyExportCancelled, PrivacyExportExpired, PrivacyExportFailed:
		if validPrivacyExportErasure(r.ErasureStatus, r.ErasureOperation) {
			return nil
		}
	}
	return InvalidInputError{Field: "privacy_export_cancel_result"}
}

func validPrivacyExportErasure(status PrivacyExportErasureStatus, operation *PrivacyExportErasureOperation) bool {
	if status == PrivacyExportErasureNotRequired {
		return operation == nil
	}
	if operation == nil || operation.Generation == 0 {
		return false
	}
	if _, err := ParseCommandID(string(operation.OperationID)); err != nil {
		return false
	}
	switch status {
	case PrivacyExportErasurePending, PrivacyExportErasureOutcomeUnknown:
		return operation.ReconciliationRequired
	case PrivacyExportErasureErased, PrivacyExportErasureRetainedUnderHold:
		return !operation.ReconciliationRequired
	default:
		return false
	}
}
