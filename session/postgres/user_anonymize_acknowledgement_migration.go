package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSessionAcknowledgementMigrationSource adds the session owner's
// generation-bound terminal checkpoint and canonical signed acknowledgement.
// Allocate Version after the session base schema and identity user-anonymization
// cascade migration. Existing session data and identity authority are unchanged;
// reverting dependent code leaves acknowledged checkpoints intact.
type UserAnonymizeSessionAcknowledgementMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeSessionAcknowledgementMigrationSource{}

// Load constructs one transactional, forward-only migration without I/O.
// Invalid schema, nil context or versions outside 1..MaxInt64 produce no history;
// context cancellation is preserved. Calls are safe concurrently and returned
// slices do not share caller-owned storage.
func (s UserAnonymizeSessionAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_acknowledgement_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(userAnonymizeAcknowledgementSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	step, err := migrations.NewMigration(s.Version, "identity_session_user_anonymize_acknowledgements", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

// The cascade's consumer snapshot owns admission; this table only preserves the
// session owner's terminal acknowledgement for that exact admitted generation.
// The reference lock is bounded and no existing session rows are scanned.
const userAnonymizeAcknowledgementSchemaSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.user_anonymize_acknowledgements (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/session'
  CHECK(consumer_id='identity/session'),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION @schema@.keep_user_anonymize_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'user anonymization session acknowledgement is immutable'
  USING ERRCODE='23514', CONSTRAINT='user_anonymize_acknowledgement_guard';
END;
$guard$;
CREATE TRIGGER user_anonymize_acknowledgement_guard
 BEFORE UPDATE OR DELETE ON @schema@.user_anonymize_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_user_anonymize_acknowledgement();`
