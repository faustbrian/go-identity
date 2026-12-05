package reference

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// AnonymizedArchiveErasureBatch describes only the export jobs in this page.
// More reports remaining export pages, not success or full anonymization.
type AnonymizedArchiveErasureBatch struct {
	Jobs []AnonymizedArchiveErasureJob
	More bool
}

// AnonymizedArchiveErasureJob reports the original job and each retained
// object generation. A job that never reserved an object has no results.
type AnonymizedArchiveErasureJob struct {
	ExportID     identity.PrivacyExportJobID
	PrivacyEpoch uint64
	Objects      []AnonymizedArchiveErasureObject
}

// AnonymizedArchiveErasureObject identifies the exact primary object outcome.
// Pending, unknown and retained under hold do not mean ciphertext was erased.
type AnonymizedArchiveErasureObject struct {
	ObjectGeneration uint64
	Result           identity.ExportErasureResult
}

// ProcessAnonymizedExportBatch is a trusted worker entry point, available only
// with both native user anonymization and local archive erasure selected. It
// consumes an admitted pending cascade, schedules older exports and drives
// their recorded operations through the same local hold and erasure owners.
// Start with a zero cursor; use the last job's privacy epoch for the next page.
// Retry a page after errors or to revisit nonterminal outcomes; an unknown
// operation is observed but never sent again. No status certifies cascade
// completion. This method does not start a worker or expose an HTTP endpoint.
func (s *PrivacyArchiveErasureService) ProcessAnonymizedExportBatch(ctx context.Context, scope kernel.UserAnonymizeExportScope, afterPrivacyEpoch uint64, limit int) (AnonymizedArchiveErasureBatch, error) {
	var zero AnonymizedArchiveErasureBatch
	owner, work, done, err := s.enter(ctx)
	if err != nil {
		return zero, err
	}
	defer done()
	if s.state.features.userAnonymization == nil {
		return zero, identity.UnavailableError{}
	}
	page, err := owner.store.ScheduleAnonymizedExportBatch(work, scope, afterPrivacyEpoch, limit)
	if err != nil {
		return zero, err
	}
	batch := AnonymizedArchiveErasureBatch{Jobs: make([]AnonymizedArchiveErasureJob, 0, len(page.Jobs)), More: page.More}
	for _, job := range page.Jobs {
		objects, err := owner.store.ReadAnonymizedExportErasures(work, scope, job.ExportID)
		if err != nil {
			return zero, err
		}
		result := AnonymizedArchiveErasureJob{ExportID: job.ExportID, PrivacyEpoch: job.PrivacyEpoch,
			Objects: make([]AnonymizedArchiveErasureObject, 0, len(objects))}
		for _, object := range objects {
			observed, err := owner.processAnonymizedArchive(work, scope, object)
			if err != nil {
				return zero, err
			}
			result.Objects = append(result.Objects, AnonymizedArchiveErasureObject{ObjectGeneration: object.Request.ObjectGeneration, Result: observed})
		}
		batch.Jobs = append(batch.Jobs, result)
	}
	if err := work.Err(); err != nil {
		return zero, err
	}
	return batch, nil
}

func (s *privacyArchiveErasureState) processAnonymizedArchive(ctx context.Context, scope kernel.UserAnonymizeExportScope, object kernel.UserAnonymizeExportErasure) (identity.ExportErasureResult, error) {
	req := object.Request
	switch object.Result.State {
	case identity.ExportErasureErased, identity.ExportErasureRetainedUnderHold:
		return object.Result, nil
	case identity.ExportErasureOutcomeUnknown:
		return s.native.ReconcileExportErasure(ctx, req)
	case identity.ExportErasurePending:
		if req.LegalHoldVersion == 1 {
			if err := s.prepareAnonymizedArchiveInitialFence(ctx, scope, req); err != nil {
				if _, ok := errors.AsType[identity.ConflictError](err); ok {
					return s.native.ExportErasureStatus(ctx, req)
				}
				return identity.ExportErasureResult{}, err
			}
		}
		return s.applyExportErasure(ctx, req)
	default:
		return identity.ExportErasureResult{}, identity.UnavailableError{}
	}
}

func (s *privacyArchiveErasureState) prepareAnonymizedArchiveInitialFence(ctx context.Context, scope kernel.UserAnonymizeExportScope, req identity.ExportErasureRequest) error {
	if err := s.storage.requireRelease(ctx, req.TenantID, req.SubjectID, req.LegalHoldVersion); err == nil {
		return nil
	}
	if err := s.store.ConfirmInitialAnonymizedArchiveErasure(ctx, scope, req); err != nil {
		return err
	}
	if err := s.storage.initializeInitialUnheld(ctx, req.TenantID, req.SubjectID); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if errors.Is(err, errPrivacyArchiveHoldFence) {
			return identity.ConflictError{}
		}
		return identity.UnavailableError{}
	}
	return nil
}
