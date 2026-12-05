package reference

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type privacyArchiveErasureState struct {
	store   *kernel.PrivacyExportWorkerStore
	native  identity.ExportErasureConsumer
	storage *localPrivacyArchiveErasureStorage
}

// PrivacyArchiveErasureService is the selected direct-Go worker handle for
// already denied local archives. It never authenticates administrators,
// releases holds, mounts HTTP routes, or starts a worker.
type PrivacyArchiveErasureService struct{ state *storeState }

var _ identity.ExportErasureConsumer = (*PrivacyArchiveErasureService)(nil)

// PrivacyArchiveErasure returns the worker handle only when erasure was
// explicitly selected on the same local archive as hold administration.
func (f FeatureSet) PrivacyArchiveErasure() (*PrivacyArchiveErasureService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	features := f.state.features
	if f.state.closed || features == nil || !features.composed || features.privacyArchiveHold == nil ||
		features.privacyArchiveHold.erasure == nil {
		return nil, identity.UnavailableError{}
	}
	return &PrivacyArchiveErasureService{state: f.state}, nil
}

// ResumeHeldErasure schedules one fresh native erasure generation for an
// already denied object. The exact release must be durable both locally and
// on the primary. No storage deletion is performed by scheduling.
func (s *PrivacyArchiveErasureService) ResumeHeldErasure(ctx context.Context, job kernel.PrivacyExportWorkerJobKey, objectGeneration, releasedVersion uint64) (identity.ExportErasureRequest, identity.ExportErasureResult, error) {
	owner, work, done, err := s.enter(ctx)
	if err != nil {
		return identity.ExportErasureRequest{}, identity.ExportErasureResult{}, err
	}
	defer done()
	if err := owner.storage.requireRelease(work, job.TenantID, job.UserID, releasedVersion); err != nil {
		if ctxErr := work.Err(); ctxErr != nil {
			return identity.ExportErasureRequest{}, identity.ExportErasureResult{}, ctxErr
		}
		return identity.ExportErasureRequest{}, identity.ExportErasureResult{}, identity.ConflictError{}
	}
	return owner.store.ResumeHeldErasure(work, job, objectGeneration, releasedVersion)
}

// PrepareInitialExpiredArchiveErasure installs the original unheld version-1
// fence only after the primary confirms a genuinely expired publication's
// exact pending request. It does not schedule an erasure, arm an attempt, or
// delete bytes. A later hold or a missing later release cannot be repaired by
// initialization. ApplyExportErasure independently rechecks both owners.
func (s *PrivacyArchiveErasureService) PrepareInitialExpiredArchiveErasure(ctx context.Context, req identity.ExportErasureRequest) error {
	if err := req.Validate(); err != nil {
		return err
	}
	owner, work, done, err := s.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	if err := owner.store.ConfirmInitialExpiredArchiveErasure(work, req); err != nil {
		return err
	}
	if err := owner.storage.initializeInitialUnheld(work, req.TenantID, req.SubjectID); err != nil {
		if ctxErr := work.Err(); ctxErr != nil {
			return ctxErr
		}
		if errors.Is(err, errPrivacyArchiveHoldFence) {
			return identity.ConflictError{}
		}
		return identity.UnavailableError{}
	}
	return nil
}

// ApplyExportErasure attempts the exact scheduled local deletion once. If
// the corresponding local unheld fence is not ready, report only the durable primary
// status without arming an attempt. The provider rechecks the fence while
// applying the effect; a race cannot grant deletion.
func (s *PrivacyArchiveErasureService) ApplyExportErasure(ctx context.Context, req identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	if err := req.Validate(); err != nil {
		return identity.ExportErasureResult{}, err
	}
	owner, work, done, err := s.enter(ctx)
	if err != nil {
		return identity.ExportErasureResult{}, err
	}
	defer done()
	return owner.applyExportErasure(work, req)
}

func (s *privacyArchiveErasureState) applyExportErasure(ctx context.Context, req identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	if err := s.storage.requireRelease(ctx, req.TenantID, req.SubjectID, req.LegalHoldVersion); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return identity.ExportErasureResult{}, ctxErr
		}
		return s.native.ExportErasureStatus(ctx, req)
	}
	return s.native.ApplyExportErasure(ctx, req)
}

// ExportErasureStatus returns the exact retained operation's primary state
// without calling storage or renewing its deadline.
func (s *PrivacyArchiveErasureService) ExportErasureStatus(ctx context.Context, req identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	owner, work, done, err := s.enter(ctx)
	if err != nil {
		return identity.ExportErasureResult{}, err
	}
	defer done()
	return owner.native.ExportErasureStatus(work, req)
}

// ReconcileExportErasure observes absence behind permanent object write
// denial. It never reissues the original destructive operation.
func (s *PrivacyArchiveErasureService) ReconcileExportErasure(ctx context.Context, req identity.ExportErasureRequest) (identity.ExportErasureResult, error) {
	owner, work, done, err := s.enter(ctx)
	if err != nil {
		return identity.ExportErasureResult{}, err
	}
	defer done()
	return owner.native.ReconcileExportErasure(work, req)
}

func (s *PrivacyArchiveErasureService) enter(ctx context.Context) (*privacyArchiveErasureState, context.Context, func(), error) {
	if s == nil || s.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	work, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	holds := s.state.features.privacyArchiveHold
	if holds == nil || holds.erasure == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return holds.erasure, work, done, nil
}
