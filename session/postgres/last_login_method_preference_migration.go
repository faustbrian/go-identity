package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// LastLoginMethodPreferenceMigrationSource adds the clear watermark and rolling
// writer fence to optional last-method storage. Allocate a permanent version
// after both LastLoginMethodMigrationSource steps and apply it before enabling
// native preference commands. The existing validated scoped FK is required.
//
// The nullable column has no default, rewrite or backfill; existing consent and
// observations are unchanged. The check is enforced for new writes without
// scanning existing rows. DDL locks are bounded by a five-second lock timeout.
// The schema-qualified SECURITY INVOKER trigger adds no grants and lets older
// signin binaries keep their original conditional UPDATE: stale proofs affect
// zero rows after a clear. Unselected installations gain no schema dependency.
// Reverting code retains this forward-only privacy fence; no down is supplied.
type LastLoginMethodPreferenceMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = LastLoginMethodPreferenceMigrationSource{}

// Load returns one immutable transactional migration without I/O and is safe
// for concurrent callers. Nil contexts, invalid schemas and versions outside
// 1..MaxInt64 fail; cancellation is preserved. The runner owns the transaction.
func (s LastLoginMethodPreferenceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_last_login_method_preference_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	migration, err := migrations.NewMigration(s.Version, "identity_session_last_login_method_preference", migrations.TransactionModeDefault,
		strings.ReplaceAll(lastLoginMethodPreferenceSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize()), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{migration}, nil
}

// The published lastLoginMethodRecordSQL cannot see a separate clear
// watermark. The trigger must suppress its stale observation, not merely reject
// it with a constraint error that would roll back the successful signin.
// PostgreSQL's ATExecAddColumn rewrites existing rows for constrained domain
// columns even without a default. Keep the column as collated base text and
// apply the existing instant domain only in the NOT VALID new-write check.
const lastLoginMethodPreferenceSQL = `SET LOCAL lock_timeout = '5s';
DO $identity_last_login_method_preference$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='@schema@.last_login_methods'::pg_catalog.regclass
  AND conname='last_login_methods_user_v1' AND contype='f' AND convalidated
  AND confrelid='identity.users'::pg_catalog.regclass
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session last login method preference requires validated tracking storage';
 END IF;
END
$identity_last_login_method_preference$;
ALTER TABLE @schema@.last_login_methods
 ADD COLUMN cleared_at text COLLATE "C",
 ADD CONSTRAINT last_login_methods_clear_v1 CHECK(
  cleared_at IS NULL OR (cleared_at::@schema@.instant IS NOT NULL
   AND cleared_at>=consented_at AND (observed_at IS NULL OR observed_at>cleared_at))) NOT VALID;
CREATE FUNCTION @schema@.fence_last_login_method_observation()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $identity_last_login_method_preference$
BEGIN
 IF NEW.observed_at IS NOT NULL AND OLD.cleared_at IS NOT NULL AND NEW.observed_at<=OLD.cleared_at THEN
  RETURN NULL;
 END IF;
 RETURN NEW;
END
$identity_last_login_method_preference$;
CREATE TRIGGER last_login_method_clear_fence
BEFORE UPDATE OF observed_at ON @schema@.last_login_methods
FOR EACH ROW EXECUTE FUNCTION @schema@.fence_last_login_method_observation();`
