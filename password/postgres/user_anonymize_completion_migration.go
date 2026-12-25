package passwordpostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeCompletionMigrationSource adds the Password owner's
// generation-bound terminal checkpoint and canonical signed acknowledgement.
// Allocate Version after the Password base schema and the identity
// user-anonymization cascade migration. Existing Password data is unchanged;
// reverting dependent code leaves acknowledged checkpoints intact.
type UserAnonymizeCompletionMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeCompletionMigrationSource{}

// Load constructs one transactional, forward-only migration without I/O.
func (s UserAnonymizeCompletionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "password_user_anonymize_completion_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_password_user_anonymize_acknowledgements", migrations.TransactionModeDefault, userAnonymizeCompletionSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

// The cascade's consumer snapshot owns admission; this table only preserves
// the Password owner's terminal acknowledgement for that exact generation.
const userAnonymizeCompletionSchemaSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE identity_password.user_anonymize_acknowledgements (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/password'
  CHECK(consumer_id='identity/password'),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION identity_password.keep_user_anonymize_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'user anonymization password acknowledgement is immutable'
  USING ERRCODE='23514', CONSTRAINT='user_anonymize_acknowledgement_guard';
END;
$guard$;
CREATE TRIGGER user_anonymize_acknowledgement_guard
 BEFORE UPDATE OR DELETE ON identity_password.user_anonymize_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION identity_password.keep_user_anonymize_acknowledgement();`
