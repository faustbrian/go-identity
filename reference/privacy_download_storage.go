package reference

import (
	"context"
	"io"
	"os"

	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// LocalPrivacyDownloadStorage opens only ciphertext whose immutable receipt
// came from the native ready-publication reader. It borrows the private root;
// the caller keeps it open and inaccessible to other writers until all use is
// finished. It authenticates bytes, not users or download capabilities.
type LocalPrivacyDownloadStorage struct{ store *privacyArchiveFileStore }

var _ sessionpg.PrivacyDownloadStorage = (*LocalPrivacyDownloadStorage)(nil)

// NewLocalPrivacyDownloadStorage does not open an object or enable a route.
func NewLocalPrivacyDownloadStorage(root *os.Root) (*LocalPrivacyDownloadStorage, error) {
	store, err := newPrivacyArchiveFileStore(root, nil)
	if err != nil {
		return nil, err
	}
	return &LocalPrivacyDownloadStorage{store: store}, nil
}

// OpenPrivacyDownloadArchive verifies the observed ciphertext in the private
// store, then hands an owned reader to the native transaction caller for
// staging only. That caller must withhold it until committed consumption.
func (s *LocalPrivacyDownloadStorage) OpenPrivacyDownloadArchive(ctx context.Context, archive kernel.PrivacyDownloadArchive) (io.ReadCloser, error) {
	if s == nil || s.store == nil || ctx == nil {
		return nil, errPrivacyArchiveFileStore
	}
	id, receipt, ok := archive.StorageBinding()
	if !ok {
		return nil, errPrivacyArchiveFileStore
	}
	return s.store.open(ctx, privacyArchiveObjectID(id), privacyArchiveObjectReceipt{Bytes: receipt.ByteLength, Digest: receipt.Digest})
}
