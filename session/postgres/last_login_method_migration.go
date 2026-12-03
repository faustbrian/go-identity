package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// LastLoginMethodMigrationSource installs optional consent and last-successful-
// method storage after MigrationSource and the identity.users parent table.
// Allocate two permanent ordered versions in the composition's sole history.
// The first creates an empty table and an enforced, not-yet-validated scoped
// foreign key; the second validates it in a separate transaction. No existing
// users opt in, no data is backfilled, and no tracking feature is enabled.
// Reverting application code retains this table; no destructive down is supplied.
type LastLoginMethodMigrationSource struct {
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = LastLoginMethodMigrationSource{}

// Load returns immutable forward-only SQL without I/O and is safe for concurrent
// callers. Nil contexts, invalid schemas and invalid version allocations fail;
// cancellation is preserved. Install both steps before enabling a native writer.
func (s LastLoginMethodMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_last_login_method_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	expand, err := migrations.NewMigration(s.Version, "identity_session_last_login_method", migrations.TransactionModeDefault, strings.ReplaceAll(lastLoginMethodExpandSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_session_last_login_method_validate", migrations.TransactionModeDefault, strings.ReplaceAll(lastLoginMethodValidateSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

// Creating this empty table cannot rewrite existing users or sessions. The FK
// briefly locks its existing parent, bounded by lock_timeout; NOT VALID avoids
// holding that lock across validation. Observation fields are an optional unit:
// consent alone is durable, but a partially recorded login is never valid.
const lastLoginMethodExpandSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.last_login_methods(
 tenant_id @schema@.scope_id NOT NULL,
 user_id @schema@.scope_id NOT NULL,
 namespace @schema@.scope_id NOT NULL,
 notice_version @schema@.scope_id NOT NULL,
 consented_at @schema@.instant NOT NULL,
 method text COLLATE "C",
 observed_at @schema@.instant,
 expires_at @schema@.instant,
 CONSTRAINT last_login_methods_pkey PRIMARY KEY(tenant_id,user_id,namespace),
 CONSTRAINT last_login_methods_observation_v1 CHECK(
  (method IS NULL AND observed_at IS NULL AND expires_at IS NULL)
  OR (method IS NOT NULL AND observed_at IS NOT NULL AND expires_at IS NOT NULL)),
 CONSTRAINT last_login_methods_method_v1 CHECK(method ~ '^[a-z0-9][a-z0-9._:-]{0,63}$'),
 CONSTRAINT last_login_methods_observed_at_v1 CHECK(observed_at >= consented_at),
 CONSTRAINT last_login_methods_expires_at_v1 CHECK(expires_at > observed_at)
);
ALTER TABLE @schema@.last_login_methods
 ADD CONSTRAINT last_login_methods_user_v1
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id) ON DELETE CASCADE NOT VALID;`

const lastLoginMethodValidateSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.last_login_methods VALIDATE CONSTRAINT last_login_methods_user_v1;`
