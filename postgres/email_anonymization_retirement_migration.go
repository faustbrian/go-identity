package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// EmailAnonymizationRetirementMigrationSource expands the native retirement
// owner's original-command uniqueness to an exact set of distinct identifiers.
// Install IndexVersion outside a transaction, then CutoverVersion, before the
// email batch consumer. Ordinary one-target writers retain their original
// journal/fingerprint and explicit-column INSERT semantics. No data backfill or
// destructive down exists. Reverting code does not undo retirement history.
type EmailAnonymizationRetirementMigrationSource struct {
	IndexVersion   migrations.Version
	CutoverVersion migrations.Version
}

// Load returns the separate concurrent build and bounded metadata cutover
// without I/O. Cancellation cannot leave a partial migration.
func (s EmailAnonymizationRetirementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.IndexVersion == 0 || s.IndexVersion >= s.CutoverVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "email_anonymization_retirement_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_email_anonymization_retirement_index", migrations.TransactionModeNone, emailAnonymizationRetirementIndexSQL, "")
	if err != nil {
		return nil, err
	}
	cutover, err := migrations.NewMigration(s.CutoverVersion, "identity_email_anonymization_retirement_cutover", migrations.TransactionModeDefault, emailAnonymizationRetirementCutoverSQL, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{index, cutover}, nil
}

const emailAnonymizationRetirementIndexSQL = `CREATE UNIQUE INDEX CONCURRENTLY identity_identifier_retirement_command_target
 ON identity.identifier_retirements(tenant_id,command_id,identifier_id)`

// The stricter old unique constraint remains until this prepared unique index
// is ready. Attaching it and dropping the old constraint is metadata-only under
// one short bounded lock; no retained retirement scan runs under that lock.
const emailAnonymizationRetirementCutoverSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity.identifier_retirements
 ADD CONSTRAINT identifier_retirements_command_target_key UNIQUE USING INDEX identity_identifier_retirement_command_target,
 DROP CONSTRAINT identifier_retirements_tenant_id_command_id_key;`
