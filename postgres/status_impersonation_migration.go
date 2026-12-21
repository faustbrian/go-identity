package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// StatusImpersonationMigrationSource supplies one separately allocated forward
// checkpoint suffix after StatusMigrationSource. Apply before selecting the
// native contributor. Existing status admission history/rows stay unchanged.
// Reverting code retains terminal effects/checkpoints; there is no down SQL.
type StatusImpersonationMigrationSource struct{ Version migrations.Version }

func (s StatusImpersonationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "status_impersonation_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_status_impersonation_checkpoints", migrations.TransactionModeDefault, statusImpersonationSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

const statusImpersonationSchemaSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity.status_impersonation_checkpoints (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 consumer_id text COLLATE "C" NOT NULL CHECK(consumer_id='identity/impersonation'),
 command_id text COLLATE "C" NOT NULL,
 event_id text COLLATE "C" NOT NULL,
 aggregate_version identity.version NOT NULL,
 authority_version identity.version NOT NULL,
 applied_at timestamptz NOT NULL CHECK(isfinite(applied_at)),
 PRIMARY KEY(tenant_id,cascade_id,consumer_id),
 UNIQUE(tenant_id,command_id),
 FOREIGN KEY(tenant_id,cascade_id,consumer_id) REFERENCES identity.status_consumers(tenant_id,cascade_id,consumer_id)
);
CREATE FUNCTION identity.keep_status_impersonation_checkpoint() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'status impersonation checkpoint is immutable' USING ERRCODE='23514';
END;
$guard$;
CREATE TRIGGER keep_status_impersonation_checkpoint BEFORE UPDATE OR DELETE
 ON identity.status_impersonation_checkpoints FOR EACH ROW
 EXECUTE FUNCTION identity.keep_status_impersonation_checkpoint();`
