package reference

import (
	"context"
	"errors"

	emailpg "github.com/faustbrian/go-identity/email/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationOwnerStorageError refuses startup, readiness and each
// email or phone owner operation when the operator-installed native storage
// that owner reads is missing or has a different shape. Install the
// documented migration sources with their native runner. It unwraps to
// identity.UnavailableError.
type UserAnonymizationOwnerStorageError = kernel.UserAnonymizeOwnerStorageError

// requireLaneOwnerStorage verifies the exact operator-installed shape for the
// composed email and phone owner applications at startup and readiness. The
// owners repeat the check inside each operation's transaction. Reference
// never installs or adopts this storage.
func (s StoreSet) requireLaneOwnerStorage(ctx context.Context, n *userAnonymizationState) error {
	for _, selected := range []struct {
		on    bool
		shape kernel.UserAnonymizeOwnerStorageShape
	}{{n.emailApplication, emailpg.UserAnonymizeEmailStorageShape()}, {n.phoneApplication, kernel.UserAnonymizePhoneStorageShape()}} {
		if !selected.on {
			continue
		}
		if err := kernel.RequireUserAnonymizeOwnerStorage(ctx, s.state.pool.Raw(), selected.shape); err != nil {
			var storage UserAnonymizationOwnerStorageError
			if errors.As(err, &storage) {
				return err
			}
			return checkFailure(ctx, err)
		}
	}
	return nil
}
