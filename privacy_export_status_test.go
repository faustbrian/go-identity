package identity

import (
	"errors"
	"testing"
	"time"
)

func TestPrivacyExportStatusSeparatesJobAndErasureEvidence(t *testing.T) {
	job, err := NewPrivacyExportJobID()
	if err != nil {
		t.Fatal(err)
	}
	operation, err := NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		status PrivacyExportStatusResult
		valid  bool
	}{
		{name: "queued before any object", status: PrivacyExportStatusResult{Status: PrivacyExportQueued, Version: 1, ErasureStatus: PrivacyExportErasureNotRequired}, valid: true},
		{name: "running with reserved storage", status: PrivacyExportStatusResult{Status: PrivacyExportRunning, Version: 2, ObjectState: "staging", ErasureStatus: PrivacyExportErasureNotRequired}, valid: true},
		{name: "cancelled before any object", status: PrivacyExportStatusResult{Status: PrivacyExportCancelled, Version: 1, ErasureStatus: PrivacyExportErasureNotRequired}, valid: true},
		{name: "cancelled but cleanup pending", status: PrivacyExportStatusResult{Status: PrivacyExportCancelled, Version: 2, ObjectState: "erasure-pending", ErasureStatus: PrivacyExportErasurePending, ErasureOperation: &PrivacyExportErasureOperation{OperationID: operation, Generation: 1, ReconciliationRequired: true}}, valid: true},
		{name: "cancelled with retained hold", status: PrivacyExportStatusResult{Status: PrivacyExportCancelled, Version: 2, ObjectState: "retained-encrypted-under-hold", ErasureStatus: PrivacyExportErasureRetainedUnderHold, ErasureOperation: &PrivacyExportErasureOperation{OperationID: operation, Generation: 1}}, valid: true},
		{name: "queued cannot name storage", status: PrivacyExportStatusResult{Status: PrivacyExportQueued, Version: 1, ObjectState: "staging", ErasureStatus: PrivacyExportErasureNotRequired}},
		{name: "ready cannot omit authenticated artifact", status: PrivacyExportStatusResult{Status: PrivacyExportReady, Version: 1, ObjectState: "published", ErasureStatus: PrivacyExportErasureNotRequired}},
		{name: "cancelled cannot still be published", status: PrivacyExportStatusResult{Status: PrivacyExportCancelled, Version: 1, ObjectState: "published", ErasureStatus: PrivacyExportErasureNotRequired}},
		{name: "unknown cannot masquerade as erased", status: PrivacyExportStatusResult{Status: PrivacyExportCancelled, Version: 2, ObjectState: "erasure-outcome-unknown", ErasureStatus: PrivacyExportErasureErased, ErasureOperation: &PrivacyExportErasureOperation{OperationID: operation, Generation: 1}}},
		{name: "pending needs original erasure identity", status: PrivacyExportStatusResult{Status: PrivacyExportCancelled, Version: 2, ObjectState: "erasure-pending", ErasureStatus: PrivacyExportErasurePending}},
		{name: "pending never claims reconciliation complete", status: PrivacyExportStatusResult{Status: PrivacyExportCancelled, Version: 2, ObjectState: "erasure-pending", ErasureStatus: PrivacyExportErasurePending, ErasureOperation: &PrivacyExportErasureOperation{OperationID: operation, Generation: 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.status.ExportID = job
			tc.status.Contributors = []ContributorReceipt{}
			err := tc.status.Validate()
			var invalid InvalidInputError
			if tc.valid && err != nil || !tc.valid && !errors.As(err, &invalid) {
				t.Fatal("unexpected export status validation", err)
			}
		})
	}
}

func TestPrivacyExportStatusRequiresExactCompletedManifestReceipts(t *testing.T) {
	job, err := NewPrivacyExportJobID()
	if err != nil {
		t.Fatal(err)
	}
	result := PrivacyExportStatusResult{
		ExportID: job, Version: 7, Status: PrivacyExportReady, ObjectState: "published",
		ErasureStatus: PrivacyExportErasureNotRequired, ExpiresAt: time.Unix(1_800_000_000, 0).UTC(),
		Contributors: []ContributorReceipt{
			{Owner: "identity", Status: ContributorCompleted, Digest: [32]byte{1}},
			{Owner: "identity/apikey", Status: ContributorOmitted, Digest: [32]byte{2}, OmissionReason: "not-applicable"},
		},
	}
	if err := result.Validate(); err != nil {
		t.Fatal("valid authenticated receipt shape rejected", err)
	}
	for _, change := range []func(*PrivacyExportStatusResult){
		func(r *PrivacyExportStatusResult) { r.Version = 0 },
		func(r *PrivacyExportStatusResult) { r.Contributors[1].Owner = "identity" },
		func(r *PrivacyExportStatusResult) { r.Contributors[1].OmissionReason = "unavailable" },
		func(r *PrivacyExportStatusResult) { r.Contributors[0].Digest = [32]byte{} },
		func(r *PrivacyExportStatusResult) { r.Contributors[0].Status = ContributorFailed },
		func(r *PrivacyExportStatusResult) { r.ExpiresAt = time.Time{} },
	} {
		candidate := result
		candidate.Contributors = append([]ContributorReceipt(nil), result.Contributors...)
		change(&candidate)
		var invalid InvalidInputError
		if err := candidate.Validate(); !errors.As(err, &invalid) {
			t.Fatal("invalid receipt was accepted", err)
		}
	}
}
