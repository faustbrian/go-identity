package identity

import "time"

// ContributorStatus describes a public, redacted contributor receipt.
type ContributorStatus string

const (
	ContributorCompleted ContributorStatus = "completed"
	ContributorOmitted   ContributorStatus = "omitted"
	ContributorFailed    ContributorStatus = "failed"
)

// ContributorReceipt describes one authenticated manifest fragment, not its
// content, original checkpoint, credentials, or provider metadata.
type ContributorReceipt struct {
	Owner          string
	Status         ContributorStatus
	Digest         [32]byte
	OmissionReason string
}

// PrivacyExportErasureStatus is the public object-cleanup state, independent
// of the job state and never evidence of download authority.
type PrivacyExportErasureStatus string

const (
	PrivacyExportErasureNotRequired       PrivacyExportErasureStatus = "not-required"
	PrivacyExportErasurePending           PrivacyExportErasureStatus = "erasure-pending"
	PrivacyExportErasureOutcomeUnknown    PrivacyExportErasureStatus = "erasure-outcome-unknown"
	PrivacyExportErasureErased            PrivacyExportErasureStatus = "erased"
	PrivacyExportErasureRetainedUnderHold PrivacyExportErasureStatus = "retained-encrypted-under-hold"
)

// PrivacyExportErasureOperation identifies the original durable request. It
// contains no storage reference, evidence key, or authority to run erasure.
type PrivacyExportErasureOperation struct {
	OperationID            CommandID
	Generation             uint64
	ReconciliationRequired bool
}

// PrivacyExportStatusResult is a redacted observation from the primary owner.
// Version is 1 before the first claim, then the retained worker generation;
// it remains stable across steps of the same incarnation. ObjectState is empty
// only when no object is present in the observed incarnation. A job may be
// cancelled while the object still requires erasure. ExpiresAt and Contributors
// come from the original authenticated seal, not a calendar or live read.
// The caller owns the returned slice and operation. Neither is authorization.
type PrivacyExportStatusResult struct {
	ExportID         PrivacyExportJobID
	Version          uint64
	Status           PrivacyExportStatus
	ObjectState      string
	Contributors     []ContributorReceipt
	ExpiresAt        time.Time
	ErasureStatus    PrivacyExportErasureStatus
	ErasureOperation *PrivacyExportErasureOperation
}

// Validate checks the shape of the redacted projection only. It cannot prove
// that an object is current, that its seal was valid, or that erasure occurred.
func (r PrivacyExportStatusResult) Validate() error {
	invalid := InvalidInputError{Field: "privacy_export_status_result"}
	if _, err := ParsePrivacyExportJobID(string(r.ExportID)); err != nil || r.Version == 0 || !r.validState() {
		return invalid
	}
	if r.Contributors == nil || len(r.Contributors) > 128 || (len(r.Contributors) == 0) != r.ExpiresAt.IsZero() {
		return invalid
	}
	if (r.ObjectState == "" || r.ObjectState == "staging") && !r.ExpiresAt.IsZero() ||
		(r.ObjectState == "sealed" || r.ObjectState == "published") && r.ExpiresAt.IsZero() {
		return invalid
	}
	if !r.ExpiresAt.IsZero() && (r.ExpiresAt.Location() != time.UTC || r.ExpiresAt.Year() < 1 || r.ExpiresAt.Year() > 9999 || r.ExpiresAt.Nanosecond()%1000 != 0) {
		return invalid
	}
	previous := ""
	for _, c := range r.Contributors {
		if !validDirectoryID(c.Owner) || c.Owner <= previous || c.Digest == ([32]byte{}) || !validExportContributorReceipt(c) {
			return invalid
		}
		previous = c.Owner
	}
	return nil
}

func (r PrivacyExportStatusResult) validState() bool {
	switch r.Status {
	case PrivacyExportQueued:
		return r.Version == 1 && r.ObjectState == "" && r.hasNoErasure()
	case PrivacyExportRunning:
		return (r.ObjectState == "" || r.ObjectState == "staging" || r.ObjectState == "sealed") && r.hasNoErasure()
	case PrivacyExportReady:
		return r.ObjectState == "published" && r.hasNoErasure()
	case PrivacyExportCancelled, PrivacyExportExpired, PrivacyExportFailed:
		if r.ObjectState == "" {
			return r.hasNoErasure()
		}
		if r.ErasureOperation == nil || r.ErasureOperation.Generation == 0 || string(r.ErasureStatus) != r.ObjectState {
			return false
		}
		if _, err := ParseCommandID(string(r.ErasureOperation.OperationID)); err != nil {
			return false
		}
		switch r.ErasureStatus {
		case PrivacyExportErasurePending, PrivacyExportErasureOutcomeUnknown:
			return r.ErasureOperation.ReconciliationRequired
		case PrivacyExportErasureErased, PrivacyExportErasureRetainedUnderHold:
			return !r.ErasureOperation.ReconciliationRequired
		}
	}
	return false
}

func (r PrivacyExportStatusResult) hasNoErasure() bool {
	return r.ErasureStatus == PrivacyExportErasureNotRequired && r.ErasureOperation == nil
}

func validExportContributorReceipt(c ContributorReceipt) bool {
	switch c.Status {
	case ContributorCompleted:
		return c.OmissionReason == ""
	case ContributorOmitted:
		return c.OmissionReason == "not-applicable"
	default:
		// A failed contributor has no authenticated seal receipt to project.
		return false
	}
}
