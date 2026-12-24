package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordRetainedPreparationIndexMigrationSource builds the
// partial index the Password residue gate's tenant-wide unattributed probe
// seeks. Committed completions keep their output, so both indexes cover
// only commands that did not commit: one with retained preparation, one
// over admin password sets, whose admin-keyed input the probe then reads
// by command. A tenant with none is answered without scanning its
// committed commands or mappings. The probe repeats each predicate verbatim so the
// planner can prove it. Install after the preparation and request-key
// preparation schemas.
//
// The build runs outside a transaction and allows ordinary reads and
// writes; its SHARE UPDATE EXCLUSIVE lock conflicts only with DDL, VACUUM
// and other index builds, so a queued build never stalls traffic. It
// consumes I/O and WAL for one pass over identity.commands. An interrupted
// build leaves an invalid index: drop it concurrently before retrying. No
// IF NOT EXISTS adopts partial state. There is no destructive downgrade.
type UserAnonymizePasswordRetainedPreparationIndexMigrationSource struct {
	Version        migrations.Version
	MappingVersion migrations.Version
	InputVersion   migrations.Version
}

// Load returns three non-transactional migrations without I/O: the retained
// preparation index, the uncommitted admin password set index, and the
// retained admin password set input index for inputs whose command row was
// never created.
func (s UserAnonymizePasswordRetainedPreparationIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.MappingVersion <= s.Version || s.InputVersion <= s.MappingVersion || s.InputVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_password_retained_preparation_index_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_commands_retained_preparation_index", migrations.TransactionModeNone, passwordRetainedPreparationIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	mapping, err := migrations.NewMigration(s.MappingVersion, "identity_commands_uncommitted_admin_password_set_index", migrations.TransactionModeNone, uncommittedAdminPasswordSetIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	input, err := migrations.NewMigration(s.InputVersion, "identity_admin_password_set_retained_input_index", migrations.TransactionModeNone, adminPasswordSetRetainedInputIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step, mapping, input}, nil
}

// CREATE INDEX CONCURRENTLY must be the migration's only statement: several
// statements in one simple query run in an implicit transaction, which
// PostgreSQL refuses for a concurrent build.
const passwordRetainedPreparationIndexSQL = `CREATE INDEX CONCURRENTLY commands_uncommitted_retained_preparation
 ON identity.commands(tenant_id,purpose) WHERE ` + uncommittedRetainedPreparationSQL + `;`

const uncommittedAdminPasswordSetIndexSQL = `CREATE INDEX CONCURRENTLY commands_uncommitted_admin_password_set
 ON identity.commands(tenant_id,command_id) WHERE ` + uncommittedAdminPasswordSetSQL + `;`

// ResolvePreparedRequestKey commits the mapping and its sealed input before
// ReserveCommand creates the journal row, so a crash or an abandoned admin
// set can leave an input with no command. Committed admin sets keep their
// inputs too (the anonymization eraser only reaches anonymized targets), so
// this index holds every retained admin set input in the tenant and the
// probe's cost grows with them.
const adminPasswordSetRetainedInputIndexSQL = `CREATE INDEX CONCURRENTLY request_key_mappings_admin_password_set_retained_input
 ON identity.request_key_mappings(tenant_id,command_id) WHERE ` + adminPasswordSetRetainedInputSQL + `;`

// Shared verbatim by the partial indexes and the residue probe.
const (
	uncommittedRetainedPreparationSQL = `preparation_ciphertext IS NOT NULL AND (state IS DISTINCT FROM 'committed' OR terminal_class IS DISTINCT FROM 'committed')`
	adminPasswordSetRetainedInputSQL  = `route_id='identity.admin.user-password-set' AND request_preparation_ciphertext IS NOT NULL`
	uncommittedAdminPasswordSetSQL    = `purpose='identity.admin.user-password-set' AND (state IS DISTINCT FROM 'committed' OR terminal_class IS DISTINCT FROM 'committed')`
)
