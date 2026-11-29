package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// SSORecoverySessionUseMigrationSource adds an opt-in nullable one-use marker
// after SSORecoverySessionMigrationSource. Version is a caller-allocated permanent
// slot in the sole migration history. Install before selecting use helpers.
// Nullable text columns have no default, rewrite or backfill. Adding the
// constrained instant domain would rewrite populated tables on PostgreSQL 18.7;
// its exact format and finite-time rules instead belong to the NOT VALID
// marker constraint, retaining original nanoseconds without scanning rows.
// PostgreSQL enforces that constraint on every new or updated row. Old writers
// insert an unused pair. DDL lock acquisition is limited to five seconds.
// There is no down migration: reverting consumers preserves retained evidence.
type SSORecoverySessionUseMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = SSORecoverySessionUseMigrationSource{}

// Load returns one forward-only transactional migration without performing IO.
// Invalid configuration is InvalidInput; nil context denies and cancellation is
// observable. Existing unmanaged columns or constraints fail rather than adopt.
func (s SSORecoverySessionUseMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_sso_recovery_use_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(ssoRecoverySessionUseSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	step, err := migrations.NewMigration(s.Version, "identity_session_sso_recovery_use", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

const ssoRecoverySessionUseSchemaSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.sso_recovery_sessions
 ADD COLUMN used_at text COLLATE "C",
 ADD COLUMN use_command_id text COLLATE "C",
 ADD CONSTRAINT sso_recovery_sessions_use_pair CHECK(
  (used_at IS NULL AND use_command_id IS NULL) OR
  (used_at IS NOT NULL AND use_command_id IS NOT NULL AND use_command_id ~ '^[A-Za-z0-9_-]{22}$'
   AND used_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{9}Z$'
   AND isfinite(used_at::timestamptz))
 ) NOT VALID;
`
