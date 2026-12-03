package identity_test

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyExportCancelResultSeparatesDenialFromErasure(t *testing.T) {
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := identity.PrivacyExportErasureOperation{OperationID: id, Generation: 1, ReconciliationRequired: true}
	invalidOp := op
	invalidOp.Generation = 0
	for _, row := range []struct {
		name string
		got  identity.PrivacyExportCancelResult
		ok   bool
	}{
		{"unallocated", identity.PrivacyExportCancelResult{Status: identity.PrivacyExportCancelled, ErasureStatus: identity.PrivacyExportErasureNotRequired}, true},
		{"pending", identity.PrivacyExportCancelResult{Status: identity.PrivacyExportCancelled, ErasureStatus: identity.PrivacyExportErasurePending, ErasureOperation: &op}, true},
		{"unknown on an expired export", identity.PrivacyExportCancelResult{Status: identity.PrivacyExportExpired, ErasureStatus: identity.PrivacyExportErasureOutcomeUnknown, ErasureOperation: &op}, true},
		{"ready is not cancelled", identity.PrivacyExportCancelResult{Status: identity.PrivacyExportReady, ErasureStatus: identity.PrivacyExportErasurePending, ErasureOperation: &op}, false},
		{"pending without durable operation", identity.PrivacyExportCancelResult{Status: identity.PrivacyExportCancelled, ErasureStatus: identity.PrivacyExportErasurePending}, false},
		{"operation cannot be substituted", identity.PrivacyExportCancelResult{Status: identity.PrivacyExportCancelled, ErasureStatus: identity.PrivacyExportErasurePending, ErasureOperation: &invalidOp}, false},
		{"erased cannot be pending reconciliation", identity.PrivacyExportCancelResult{Status: identity.PrivacyExportCancelled, ErasureStatus: identity.PrivacyExportErasureErased, ErasureOperation: &op}, false},
		{"existing cleanup is not absent", identity.PrivacyExportCancelResult{Status: identity.PrivacyExportCancelled, ErasureStatus: identity.PrivacyExportErasureNotRequired, ErasureOperation: &op}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if (row.got.Validate() == nil) != row.ok {
				t.Fatal("cancellation accepted a contradictory erasure projection")
			}
		})
	}
}
