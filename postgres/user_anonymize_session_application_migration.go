package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeSessionApplicationMigrationSource installs the identity owner's
// receipt application history after UserAnonymizeCascadeMigrationSource. It
// does not alter frozen consumer rows, admit work, or rewrite old cascades.
type UserAnonymizeSessionApplicationMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = UserAnonymizeSessionApplicationMigrationSource{}

// Load supplies one forward-only transaction with bounded metadata locks.
// Rolling back dependent code leaves the retained owner applications intact.
func (s UserAnonymizeSessionApplicationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_session_application_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_user_anonymize_session_applications", migrations.TransactionModeDefault, userAnonymizeSessionApplicationSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

const userAnonymizeSessionApplicationSchemaSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity.user_anonymize_consumer_applications (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL CHECK(consumer_id='identity/session'),
 acknowledgement_digest bytea NOT NULL CHECK(octet_length(acknowledgement_digest)=32 AND acknowledgement_digest<>decode(repeat('00',32),'hex')),
 evidence_key_version bigint NOT NULL CHECK(evidence_key_version BETWEEN 1 AND 4294967295),
 applied_at timestamptz NOT NULL CHECK(isfinite(applied_at)),
 PRIMARY KEY(tenant_id,cascade_id,generation,consumer_id),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION identity.keep_user_anonymize_consumer_application() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'user anonymization consumer application is immutable'
  USING ERRCODE='23514', CONSTRAINT='user_anonymize_consumer_application_guard';
END;
$guard$;
CREATE TRIGGER user_anonymize_consumer_application_guard
 BEFORE UPDATE OR DELETE ON identity.user_anonymize_consumer_applications FOR EACH ROW
 EXECUTE FUNCTION identity.keep_user_anonymize_consumer_application();`
