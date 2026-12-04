//go:build darwin || linux

package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const localPrivacyArchiveErasureSupported = true

type localPrivacyArchiveErasureStorage struct {
	archives *privacyArchiveFileStore
}

var _ kernel.PrivacyExportErasureStorage = (*localPrivacyArchiveErasureStorage)(nil)

func (s *localPrivacyArchiveErasureStorage) DeleteObject(ctx context.Context, fence kernel.PrivacyExportErasureFence, object kernel.PrivacyExportWorkerObjectID) error {
	id := privacyArchiveObjectID(object)
	if s == nil || !s.archives.validErasure(ctx, id) {
		return errPrivacyArchiveFileStore
	}
	return s.archives.eraseWithHoldFence(ctx, fence.TenantID, fence.SubjectID, fence.LegalHoldVersion, id)
}

func (s *localPrivacyArchiveErasureStorage) ObserveObjectAbsence(ctx context.Context, object kernel.PrivacyExportWorkerObjectID) (bool, error) {
	if s == nil || s.archives == nil {
		return false, errPrivacyArchiveFileStore
	}
	return s.archives.observeErasedWithWriteFence(ctx, privacyArchiveObjectID(object))
}

// requireRelease admits only the hold owner's already-durable exact release.
// This early worker check grants no storage effect: DeleteObject rechecks the
// same subject fence while durably closing writes and unlinking the object.
func (s *localPrivacyArchiveErasureStorage) requireRelease(ctx context.Context, tenant identity.TenantID, subject identity.UserID, version uint64) error {
	if s == nil || s.archives == nil || s.archives.syncDirectory == nil {
		return errPrivacyArchiveHoldFence
	}
	gate, err := s.archives.erasureHoldGate(ctx, tenant, subject, version)
	if err != nil {
		return err
	}
	lock, err := openPrivacyArchiveErasureLock(s.archives.root, gate)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	state, err := readPrivacyArchiveHoldState(s.archives.root, gate)
	if err != nil || state.held || state.version != version {
		return errPrivacyArchiveHoldFence
	}
	return ctx.Err()
}
