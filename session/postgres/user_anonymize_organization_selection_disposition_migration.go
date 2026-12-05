package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeOrganizationSelectionDispositionMigrationSource expands retained
// organization-selection history after OrganizationSelectionMigrationSource in
// the same Schema. Allocate two permanent ordered versions after the installed
// history and compose them with the native migrations Runner. Install this
// schema prerequisite before enabling
// a snapshot-disposal consumer. Existing intact rows and old-format writes remain
// valid; installation disposes no snapshot and changes no retained digest.
//
// The first transactional step adds nullable, default-free disposition markers
// and an enforced NOT VALID pair check while atomically relaxing both snapshot
// NOT NULL attributes. It takes a brief ACCESS EXCLUSIVE lock, bounded by a local
// two-second lock timeout, without scanning or rewriting existing rows. The
// second transaction validates the populated table with a SHARE UPDATE EXCLUSIVE
// lock and the same acquisition bound; validation scans rows but permits ordinary
// reads and writes. Apply through an operator-owned context bounded to the
// installation window. A timeout rolls back its step and permits native replay.
//
// The pair check permits only two present JSON objects without markers, or two
// SQL NULL snapshots with both markers. Existing JSON object/size checks remain.
// Generation uses numeric storage with the existing version domain's uint64
// predicate enforced in the pair check, avoiding a constrained-domain addition
// that would rewrite populated rows.
// Cascade text follows the kernel's 22-character DDL shape, not full ParseCascadeID
// validation. This storage prerequisite supplies no disposal consumer or
// organization-selection recovery or authorization contract.
// Reverting code retains this forward-only schema; restoring NOT NULL would
// fail once snapshots have been disposed, so no down migration is supplied.
type UserAnonymizeOrganizationSelectionDispositionMigrationSource struct {
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeOrganizationSelectionDispositionMigrationSource{}

// Load returns two immutable, forward-only transactional migrations without I/O.
// Nil context, invalid schema, unordered or out-of-range versions produce no
// history; cancellation and deadline errors are preserved. Calls are safe
// concurrently and returned slices do not share caller-owned storage.
func (s UserAnonymizeOrganizationSelectionDispositionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_organization_selection_disposition_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	expandSQL := strings.ReplaceAll(userAnonymizeOrganizationSelectionDispositionExpandSQL, "@schema@", schema)
	expand, err := migrations.NewMigration(s.Version, "identity_session_organization_selections_disposition", migrations.TransactionModeDefault, expandSQL, "")
	if err != nil {
		return nil, err
	}
	validateSQL := strings.ReplaceAll(userAnonymizeOrganizationSelectionDispositionValidateSQL, "@schema@", schema)
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_session_organization_selections_disposition_validate", migrations.TransactionModeDefault, validateSQL, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{expand, validate}, nil
}

// OrganizationSelectionMigrationSource's JSON checks accept SQL NULL once
// NOT NULL is relaxed. Installing the enforced pair check in that same ALTER
// leaves no intermediate
// state in which a writer can retain only half a snapshot or disposition.
// The generation predicate matches sessionSchemaSQL's version domain; keeping
// it in the NOT VALID table check avoids validating a newly added domain column
// against every existing row while holding the exclusive DDL lock.
const userAnonymizeOrganizationSelectionDispositionExpandSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE @schema@.organization_selections
 ADD COLUMN disposal_cascade_id text COLLATE "C",
 ADD COLUMN disposal_generation numeric,
 ADD CONSTRAINT organization_selections_snapshot_disposition CHECK (
  (source_record IS NOT NULL AND successor_record IS NOT NULL
   AND disposal_cascade_id IS NULL AND disposal_generation IS NULL)
  OR
  (source_record IS NULL AND successor_record IS NULL
   AND disposal_cascade_id IS NOT NULL AND disposal_cascade_id ~ '^[A-Za-z0-9_-]{22}$'
   AND disposal_generation IS NOT NULL AND disposal_generation>=1
   AND disposal_generation<=18446744073709551615 AND scale(disposal_generation)=0)
 ) NOT VALID,
 ALTER COLUMN source_record DROP NOT NULL,
 ALTER COLUMN successor_record DROP NOT NULL;`

const userAnonymizeOrganizationSelectionDispositionValidateSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE @schema@.organization_selections VALIDATE CONSTRAINT organization_selections_snapshot_disposition;`
