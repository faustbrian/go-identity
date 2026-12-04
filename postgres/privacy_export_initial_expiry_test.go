package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestInitialExpiredArchiveRequiresCurrentOriginalPendingCustody(t *testing.T) {
	request := identity.ExportErasureRequest{
		ObjectGeneration: 2, Generation: 1, LegalHoldVersion: 1,
		Custody: identity.ExportErasureSealedArchive, Reason: identity.ExportErasureLifetimeExpired,
	}
	row := scheduledExportErasure{
		request: request, result: identity.ExportErasureResult{State: identity.ExportErasurePending},
		owner: privacyPublicationIdentity{holdVersion: "1"}, jobStatus: identity.PrivacyExportExpired,
		jobGeneration: 2, manifestExpiry: time.Unix(1, 0),
	}
	if !initialExpiredArchiveMatches(request, row) {
		t.Fatal("original pending expiry did not retain its exact initial unheld scope")
	}
	for name, change := range map[string]func(*scheduledExportErasure){
		"foreign archive":       func(r *scheduledExportErasure) { r.request.ExportID = "other" },
		"new primary hold":      func(r *scheduledExportErasure) { r.owner.hold = true },
		"new primary release":   func(r *scheduledExportErasure) { r.owner.holdVersion = "3" },
		"terminal cancellation": func(r *scheduledExportErasure) { r.jobStatus = identity.PrivacyExportCancelled },
		"superseded generation": func(r *scheduledExportErasure) { r.jobGeneration++ },
		"attempt already armed": func(r *scheduledExportErasure) { r.result.State = identity.ExportErasureOutcomeUnknown },
		"no manifest expiry":    func(r *scheduledExportErasure) { r.manifestExpiry = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := row
			change(&foreign)
			if initialExpiredArchiveMatches(request, foreign) {
				t.Fatal("non-original initial expiry evidence was accepted")
			}
		})
	}
}
