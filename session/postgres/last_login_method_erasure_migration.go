package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// LastLoginMethodErasureMigrationSource erases every consent/observation namespace
// when an identity enters deleted or anonymized, in the identity transaction.
// Allocate a permanent version after both LastLoginMethodMigrationSource steps;
// the installed, validated scoped foreign key is required. Existing rows are
// not backfilled, and physical deletion retains that foreign key's cascade.
//
// This optional invoker-privileged trigger adds no grants. Before selecting it,
// every role that terminalizes identities needs USAGE on Schema and DELETE plus
// SELECT(tenant_id,user_id) on its last_login_methods table. Leave this source
// unselected until those privileges and the optional tracking schema are ready;
// unselected deployments gain no table or privilege dependency. Reverting code
// keeps this forward-only privacy protection; no destructive down is supplied.
type LastLoginMethodErasureMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = LastLoginMethodErasureMigrationSource{}

// Load returns one immutable, transactional migration without I/O and is safe
// for concurrent callers. Nil contexts, invalid schemas and versions outside
// 1..MaxInt64 fail; cancellation is preserved. The runner owns the transaction.
// Creating the trigger briefly locks identity.users, bounded by a five-second
// lock timeout, without scanning or changing existing users or observations.
func (s LastLoginMethodErasureMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_last_login_method_erasure_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Several session schemas can share identity.users. A bounded schema hash
	// gives each installation its own trigger without PostgreSQL name truncation.
	schemaDigest := sha256.Sum256([]byte(s.Schema))
	triggerName := "last_login_method_erasure_" + hex.EncodeToString(schemaDigest[:16])
	replacer := strings.NewReplacer(
		"@schema@", pgx.Identifier{s.Schema}.Sanitize(),
		"@trigger@", pgx.Identifier{triggerName}.Sanitize(),
	)
	migration, err := migrations.NewMigration(s.Version, "identity_session_last_login_method_erasure", migrations.TransactionModeDefault, replacer.Replace(lastLoginMethodErasureSQL), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{migration}, nil
}

// AnonymousDisposalDomain.apply retains identity.users tombstones through an
// UPDATE, so ON DELETE CASCADE alone cannot satisfy last-method erasure. The
// transition trigger keeps erasure in the same commit/rollback boundary and
// uses the existing (tenant_id,user_id,namespace) primary-key prefix.
const lastLoginMethodErasureSQL = `SET LOCAL lock_timeout = '5s';
DO $identity_last_login_method_erasure$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='@schema@.last_login_methods'::pg_catalog.regclass
  AND conname='last_login_methods_user_v1' AND contype='f' AND convalidated
  AND confrelid='identity.users'::pg_catalog.regclass
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session last login method erasure requires validated tracking storage';
 END IF;
END
$identity_last_login_method_erasure$;
CREATE FUNCTION @schema@.erase_last_login_methods_on_terminal_status()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $identity_last_login_method_erasure$
BEGIN
 DELETE FROM @schema@.last_login_methods
 WHERE tenant_id=NEW.tenant_id AND user_id=NEW.user_id;
 RETURN NEW;
END
$identity_last_login_method_erasure$;
CREATE TRIGGER @trigger@
AFTER UPDATE OF status ON identity.users
FOR EACH ROW
WHEN (OLD.status IS DISTINCT FROM NEW.status AND NEW.status IN ('anonymized','deleted'))
EXECUTE FUNCTION @schema@.erase_last_login_methods_on_terminal_status();`
