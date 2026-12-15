package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// TeamSelectionMigrationSource adds empty session-owned active-team preference
// storage after MigrationSource. Allocate Version permanently in the existing
// sole migration history and install it before enabling a preference writer.
// Organization and team IDs are opaque structural fields, not authority: every
// use requires current actor and active-session revalidation. Clear retains the
// preference revision with no selected dimensions; deleting its session cascades.
// Existing command/retry evidence is unchanged.
// Reverting application code retains the table; no destructive down is supplied.
type TeamSelectionMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = TeamSelectionMigrationSource{}

// Load returns independently owned forward-only SQL without I/O and is safe for
// concurrent callers. Nil contexts, invalid schema/version allocations and
// cancellation fail before constructing a migration.
func (s TeamSelectionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_team_selection_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sql := strings.ReplaceAll(teamSelectionSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_session_team_selections", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

// The table is empty, so its constraints and primary index scan no incumbent
// records. The foreign key briefly locks sessions; lock_timeout bounds that wait
// without leaking a session setting beyond the runner's migration transaction.
const teamSelectionSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.team_selections(
 tenant_id @schema@.scope_id NOT NULL,
 session_id @schema@.scope_id NOT NULL,
 session_version @schema@.version NOT NULL,
 preference_version @schema@.version NOT NULL,
 organization_id @schema@.scope_id,
 team_id @schema@.scope_id,
 CONSTRAINT team_selections_pkey PRIMARY KEY(tenant_id,session_id),
 CONSTRAINT team_selections_dimensions_v1 CHECK((organization_id IS NULL)=(team_id IS NULL)),
 CONSTRAINT team_selections_session_v1 FOREIGN KEY(tenant_id,session_id)
  REFERENCES @schema@.sessions(tenant_id,session_id) ON DELETE CASCADE
);`
