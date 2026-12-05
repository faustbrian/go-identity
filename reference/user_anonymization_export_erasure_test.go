package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAnonymizedExportBatchRequiresAnonymizationSelection(t *testing.T) {
	stores := &storeState{lifetime: t.Context(), features: &featureState{composed: true, ready: true, timeout: time.Second,
		privacyArchiveHold: &privacyArchiveHoldOwners{erasure: &privacyArchiveErasureState{}}}}
	worker, err := (FeatureSet{state: stores}).PrivacyArchiveErasure()
	if err != nil {
		t.Fatal(err)
	}
	batch, err := worker.ProcessAnonymizedExportBatch(t.Context(), kernel.UserAnonymizeExportScope{}, 0, 1)
	if !errors.As(err, new(identity.UnavailableError)) || len(batch.Jobs) != 0 || batch.More {
		t.Fatal("an archive-only selection enabled the anonymization worker", err)
	}
}

func TestAnonymizedExportUnknownOnlyReconcilesOriginalOperation(t *testing.T) {
	operation := identity.CommandID("AgICAgICAgICAgICAgICAg")
	request := identity.ExportErasureRequest{OperationID: operation, ObjectGeneration: 3, Generation: 1}
	unknown := identity.ExportErasureResult{OperationID: operation, Generation: 1, State: identity.ExportErasureOutcomeUnknown}
	native := &reconcileOnlyAnonymizedExport{t: t, request: request, result: unknown}
	owner := &privacyArchiveErasureState{native: native}
	got, err := owner.processAnonymizedArchive(t.Context(), kernel.UserAnonymizeExportScope{}, kernel.UserAnonymizeExportErasure{Request: request, Result: unknown})
	if err != nil || got != unknown || native.calls != 1 {
		t.Fatal("the unknown operation did not retain the authoritative observation", err)
	}
}

type reconcileOnlyAnonymizedExport struct {
	t       *testing.T
	request identity.ExportErasureRequest
	result  identity.ExportErasureResult
	calls   int
}

func (s *reconcileOnlyAnonymizedExport) ApplyExportErasure(context.Context, identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	s.t.Error("attempted to resend a deletion with unknown outcome")
	return identity.ExportErasureResult{}, identity.UnavailableError{}
}

func (s *reconcileOnlyAnonymizedExport) ExportErasureStatus(context.Context, identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	s.t.Error("status alone cannot reconcile the original attempt")
	return identity.ExportErasureResult{}, identity.UnavailableError{}
}

func (s *reconcileOnlyAnonymizedExport) ReconcileExportErasure(_ context.Context, req identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	s.calls++
	if req != s.request {
		s.t.Error("observed a different original attempt")
	}
	return s.result, nil
}
