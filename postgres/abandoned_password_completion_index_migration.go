package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// AbandonedPasswordCompletionIndexMigrationSource builds the partial index
// ReconcileAbandonedFeatureCommands seeks for the four password completion
// purposes (reset, phone reset and email-OTP reset completion, admin password
// set), so a pass reads only their pending rows. The build runs outside a
// transaction and allows reads and writes; an interrupted build leaves an
// invalid index to drop concurrently before retrying.
type AbandonedPasswordCompletionIndexMigrationSource struct {
	Version migrations.Version
}

// Load returns one non-transactional migration without I/O.
func (s AbandonedPasswordCompletionIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "abandoned_password_completion_index_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_commands_abandoned_password_completion", migrations.TransactionModeNone, abandonedPasswordCompletionIndexSQL(), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

func abandonedPasswordCompletionIndexSQL() string {
	return `CREATE INDEX CONCURRENTLY commands_abandoned_password_completion
 ON identity.commands(purpose,lease_until,command_id) WHERE state='pending' AND purpose IN ` + passwordUnattributedPurposesSQL + `;`
}
