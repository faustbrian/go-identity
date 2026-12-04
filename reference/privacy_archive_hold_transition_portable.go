//go:build !darwin && !linux

package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

func (*privacyArchiveFileStore) advanceErasureHold(context.Context, identity.TenantID, identity.UserID, uint64, bool) error {
	return errPrivacyArchiveFileStore
}
