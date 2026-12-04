//go:build !darwin && !linux

package reference

import (
	"context"
	"os"
)

const localPrivacyExportStorageSupported = false

func (*privacyArchiveFileStore) completePreparedArchive(context.Context, *os.Root, privacyArchiveObjectID,
	*privacyArchiveCipher, privacyArchiveCipherBinding, *privacyExportPreparedArchive, privacyExportInstallMode) (privacyArchiveObjectReceipt, error) {
	return privacyArchiveObjectReceipt{}, errPrivacyArchiveFileStore
}
