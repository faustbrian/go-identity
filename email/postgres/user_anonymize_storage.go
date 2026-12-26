package postgres

import (
	"context"
	"errors"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizeEmailStorageShape is the operator-installed storage of the
// identity/email anonymization owner: LifecycleCheckpointMigrationSource and
// kernel.EmailAnonymizationRetirementMigrationSource.
func UserAnonymizeEmailStorageShape() kernel.UserAnonymizeOwnerStorageShape {
	return kernel.UserAnonymizeOwnerStorageShape{
		Consumer: "identity/email",
		Tables: []kernel.UserAnonymizeOwnerStorageTable{{Schema: "identity_email", Table: "lifecycle_checkpoints", Columns: []string{
			"tenant_id", "subject_id", "snapshot_id", "generation", "command_id", "user_version", "privacy_epoch", "policy_version",
			"contributor_version", "contract_fingerprint", "content_digest", "retired_count", "outcome", "occurred_at", "key_version", "acknowledgement",
		}, Triggers: []kernel.UserAnonymizeOwnerStorageTrigger{{Name: "keep_email_lifecycle_checkpoint", Function: "identity_email.keep_lifecycle_checkpoint", Type: kernel.UserAnonymizeImmutableRowTrigger}}}},
		Constraints: []string{kernel.EmailAnonymizationRetirementConstraint},
	}
}

// requireEmailAnonymizeStorage verifies the shape inside the operation's own
// transaction, so storage dropped or altered after startup fails closed. The
// typed refusal is returned as is; other failures keep this owner's mapping.
func requireEmailAnonymizeStorage(ctx context.Context, q kernel.UserAnonymizeOwnerStorageReader) error {
	err := kernel.RequireUserAnonymizeOwnerStorage(ctx, q, UserAnonymizeEmailStorageShape())
	if _, ok := errors.AsType[kernel.UserAnonymizeOwnerStorageError](err); ok || err == nil {
		return err
	}
	return checkpointFailure(ctx, err)
}
