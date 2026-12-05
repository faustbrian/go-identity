package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeRotationSubjectMigrationSource installs the optional subject-order
// partial index after RotationMigrationSource in the same Schema. Permanently
// allocate Version after the installed history and compose both sources with the
// native migrations Runner. Only rows retaining source_record are indexed; the
// original rotation history requires this column, so all original rows qualify.
// This prerequisite supplies no disposal consumer, backfill or terminal effect.
// There is no destructive downgrade; reverting dependent code retains the index.
//
// Apply outside any enclosing transaction with an operator-owned context bounded
// to the installation window. Concurrent creation permits reads and writes but
// scans retained rotations, consumes build I/O and storage, and can wait for
// older transactions. Check long transactions and disk headroom before
// installation. Failure or cancellation can leave an invalid index: inspect
// pg_index.indisvalid and indisready plus the exact key columns, not just its
// name. Recovery requires explicitly dropping an invalid index concurrently
// before retrying; an existing valid index requires explicit operator adoption.
// This source never silently adopts either state.
type UserAnonymizeRotationSubjectMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeRotationSubjectMigrationSource{}

// Load returns one immutable, forward-only, nontransactional index migration
// without I/O. Nil context, invalid schema and versions outside 1..MaxInt64
// produce no history; cancellation and deadline errors are preserved. Calls are
// safe concurrently and returned slices do not share caller-owned storage.
func (s UserAnonymizeRotationSubjectMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_rotation_subject_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sql := strings.ReplaceAll(userAnonymizeRotationSubjectIndexSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	migration, err := migrations.NewMigration(s.Version, "identity_session_rotations_subject_order", migrations.TransactionModeNone, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{migration}, nil
}

// RotationMigrationSource guarantees one rotation per tenant/command. Reordering
// that primary key by subject gives a complete, stable command order without a
// session or version tie-breaker. Excluding disposed snapshots prevents bounded
// drains from repeatedly scanning a growing digest-only prefix.
const userAnonymizeRotationSubjectIndexSQL = `CREATE INDEX CONCURRENTLY session_rotations_subject_order ON @schema@.session_rotations(tenant_id,user_id,command_id) WHERE source_record IS NOT NULL;`
