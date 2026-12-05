package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestAnonymizedExportErasuresRejectUnconfiguredStore(t *testing.T) {
	scope := UserAnonymizeExportScope{
		TenantID: "AQEBAQEBAQEBAQEBAQEBAQ", UserID: "AwMDAwMDAwMDAwMDAwMDAw",
		CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1,
	}
	for _, store := range []*PrivacyExportWorkerStore{nil, {}} {
		got, err := store.ReadAnonymizedExportErasures(context.Background(), scope, "BAQEBAQEBAQEBAQEBAQEBA")
		if !errors.As(err, new(identity.InvalidInputError)) || len(got) != 0 {
			t.Fatal("an unconfigured store returned erasure custody", err)
		}
		if err := store.ConfirmInitialAnonymizedArchiveErasure(context.Background(), scope, identity.ExportErasureRequest{}); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("an unconfigured store confirmed an initial fence", err)
		}
	}
}

func TestInitialAnonymizedArchiveRequiresExactOriginalPendingCustody(t *testing.T) {
	for _, custody := range []identity.ExportErasureCustody{identity.ExportErasureSealedArchive, identity.ExportErasureStagingReservation} {
		request := identity.ExportErasureRequest{ObjectGeneration: 2, Generation: 1, LegalHoldVersion: 1,
			Custody: custody, Reason: identity.ExportErasureJobTerminated}
		row := scheduledExportErasure{request: request, result: identity.ExportErasureResult{State: identity.ExportErasurePending},
			owner: privacyPublicationIdentity{holdVersion: "1"}, jobStatus: identity.PrivacyExportCancelled, jobGeneration: 2}
		if !initialAnonymizedArchiveMatches(request, row) {
			t.Fatal("original pending custody cannot initialize its initial fence", custody)
		}
		for name, change := range map[string]func(*scheduledExportErasure){
			"substituted operation": func(r *scheduledExportErasure) { r.request.OperationID = "other" },
			"new primary hold":      func(r *scheduledExportErasure) { r.owner.hold = true },
			"later primary release": func(r *scheduledExportErasure) { r.owner.holdVersion = "3" },
			"unknown outcome":       func(r *scheduledExportErasure) { r.result.State = identity.ExportErasureOutcomeUnknown },
			"retained outcome":      func(r *scheduledExportErasure) { r.result.State = identity.ExportErasureRetainedUnderHold },
			"erased outcome":        func(r *scheduledExportErasure) { r.result.State = identity.ExportErasureErased },
		} {
			t.Run(string(custody)+"/"+name, func(t *testing.T) {
				changed := row
				change(&changed)
				if initialAnonymizedArchiveMatches(request, changed) {
					t.Fatal("non-original pending custody initialized a local fence")
				}
			})
		}
	}
}
