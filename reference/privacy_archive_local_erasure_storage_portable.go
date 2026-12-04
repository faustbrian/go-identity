//go:build !darwin && !linux

package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const localPrivacyArchiveErasureSupported = false

type localPrivacyArchiveErasureStorage struct {
	archives *privacyArchiveFileStore
}

var _ kernel.PrivacyExportErasureStorage = (*localPrivacyArchiveErasureStorage)(nil)

func (*localPrivacyArchiveErasureStorage) DeleteObject(context.Context, kernel.PrivacyExportErasureFence, kernel.PrivacyExportWorkerObjectID) error {
	return errPrivacyArchiveFileStore
}

func (*localPrivacyArchiveErasureStorage) ObserveObjectAbsence(context.Context, kernel.PrivacyExportWorkerObjectID) (bool, error) {
	return false, errPrivacyArchiveFileStore
}

func (*localPrivacyArchiveErasureStorage) requireRelease(context.Context, identity.TenantID, identity.UserID, uint64) error {
	return errPrivacyArchiveFileStore
}
