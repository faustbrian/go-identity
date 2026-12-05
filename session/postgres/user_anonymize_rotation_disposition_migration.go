package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeRotationDispositionMigrationSource expands optional retained
// rotation history after RotationMigrationSource in the same Schema. Allocate
// two permanent ordered versions after the installed history and compose them
// with the native migrations Runner. Install this prerequisite before enabling
// a snapshot-disposal consumer. Existing intact rows and old-format writes remain
// valid; installation disposes no snapshot and changes no retained digest.
//
// The first transaction adds nullable, default-free markers and an enforced
// NOT VALID pair check while atomically relaxing both snapshot NOT NULL
// attributes. Its brief ACCESS EXCLUSIVE lock is bounded by a local two-second
// lock timeout; it scans and rewrites no existing rows. The second transaction
// validates populated rows with a SHARE UPDATE EXCLUSIVE lock and the same
// acquisition bound, permitting ordinary reads and writes during the scan.
// Apply through an operator-owned context bounded to the installation window.
// A timeout rolls back its step and permits native replay.
//
// The pair check permits only two present JSON objects without markers, or two
// SQL NULL snapshots with all three markers. Numeric base types avoid the heap
// rewrite caused by adding constrained-domain columns to a populated table.
// Disposal generation admits positive uint64 values. The recorded source family
// version must also leave room for a protective successor, so MaxUint64 is not
// admissible. Existing JSON object/size checks remain in force.
//
// Cascade text follows the kernel's 22-character DDL shape, not full ParseCascadeID
// validation. No foreign key grants disposal authority: the owner application
// must parse the cascade and prove the exact committed rotation, source family
// version and admitted cascade before disposing. Reverting code retains this
// forward-only schema; restoring NOT NULL would fail after snapshot disposal,
// so no down migration is supplied.
type UserAnonymizeRotationDispositionMigrationSource struct {
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeRotationDispositionMigrationSource{}

// Load returns two immutable, forward-only transactional migrations without I/O.
// Nil context, invalid schema, unordered or out-of-range versions produce no
// history; cancellation and deadline errors are preserved. Calls are safe
// concurrently and returned slices do not share caller-owned storage.
func (s UserAnonymizeRotationDispositionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_rotation_disposition_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	schema := pgx.Identifier{s.Schema}.Sanitize()
	expandSQL := strings.ReplaceAll(userAnonymizeRotationDispositionExpandSQL, "@schema@", schema)
	expand, err := migrations.NewMigration(s.Version, "identity_session_rotations_disposition", migrations.TransactionModeDefault, expandSQL, "")
	if err != nil {
		return nil, err
	}
	validateSQL := strings.ReplaceAll(userAnonymizeRotationDispositionValidateSQL, "@schema@", schema)
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_session_rotations_disposition_validate", migrations.TransactionModeDefault, validateSQL, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{expand, validate}, nil
}

// RotationMigrationSource's JSON checks accept SQL NULL once NOT NULL is relaxed.
// Adding the enforced pair check in that same ALTER prevents a torn intermediate
// writer state. The version predicates belong in the NOT VALID table check so
// adding the numeric markers does not validate domain constraints on old rows
// while holding the exclusive DDL lock.
const userAnonymizeRotationDispositionExpandSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE @schema@.session_rotations
 ADD COLUMN disposal_cascade_id text COLLATE "C",
 ADD COLUMN disposal_generation numeric,
 ADD COLUMN source_family_version numeric,
 ADD CONSTRAINT session_rotations_snapshot_disposition CHECK (
  (source_record IS NOT NULL AND successor_record IS NOT NULL
   AND disposal_cascade_id IS NULL AND disposal_generation IS NULL AND source_family_version IS NULL)
  OR
  (source_record IS NULL AND successor_record IS NULL
   AND disposal_cascade_id IS NOT NULL AND disposal_cascade_id ~ '^[A-Za-z0-9_-]{22}$'
   AND disposal_generation IS NOT NULL AND disposal_generation>=1
   AND disposal_generation<=18446744073709551615 AND scale(disposal_generation)=0
   AND source_family_version IS NOT NULL AND source_family_version>=1
   AND source_family_version<=18446744073709551614 AND scale(source_family_version)=0)
 ) NOT VALID,
 ALTER COLUMN source_record DROP NOT NULL,
 ALTER COLUMN successor_record DROP NOT NULL;`

const userAnonymizeRotationDispositionValidateSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE @schema@.session_rotations VALIDATE CONSTRAINT session_rotations_snapshot_disposition;`
