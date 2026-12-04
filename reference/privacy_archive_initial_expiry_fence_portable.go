//go:build !darwin && !linux

package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

func (*localPrivacyArchiveErasureStorage) initializeInitialUnheld(context.Context, identity.TenantID, identity.UserID) error {
	return errPrivacyArchiveFileStore
}
