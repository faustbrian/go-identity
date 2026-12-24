package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-identity/apikey"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationMigrationSource adds, after the native key history and the
// kernel's user anonymization consumer history, the signed anonymization
// acknowledgements of the identity/apikey and identity/apikey/valkey
// consumers (Version; rows are written once and never changed or truncated)
// and a per-key command evidence index (IndexVersion, above Version), built
// concurrently outside a transaction so a key's evidence is found without a
// table scan. Drop an invalid concurrent build before retrying it;
// UserAnonymization.CheckSchema accepts only a valid, ready index.
type UserAnonymizationMigrationSource struct {
	Version      migrations.Version
	IndexVersion migrations.Version
}

func (s UserAnonymizationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.IndexVersion <= s.Version || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, apikey.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	table, err := migrations.NewMigration(s.Version, "identity_api_keys_user_anonymize_acknowledgements", migrations.TransactionModeDefault, userAnonymizationSQL, "")
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_api_keys_command_effects_key", migrations.TransactionModeNone, userAnonymizationIndexSQL, "")
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	return []migrations.Migration{table, index}, nil
}

const userAnonymizationIndexSQL = `CREATE INDEX CONCURRENTLY identity_api_keys_command_effects_key
 ON identity_api_keys.command_effects(tenant_id,key_id);`

const userAnonymizationSchemaReadySQL = `SELECT pg_catalog.to_regclass('identity_api_keys.user_anonymize_acknowledgements') IS NOT NULL AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('identity_api_keys.identity_api_keys_command_effects_key')
 AND i.indrelid=pg_catalog.to_regclass('identity_api_keys.command_effects')
 AND i.indisvalid AND i.indisready AND i.indislive
)`

const userAnonymizationSQL = `CREATE TABLE identity_api_keys.user_anonymize_acknowledgements (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL CHECK(consumer_id IN ('identity/apikey','identity/apikey/valkey')),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation,consumer_id),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION identity_api_keys.keep_user_anonymize_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'API-key anonymization acknowledgements are immutable' USING ERRCODE='55000';
END
$guard$;
CREATE TRIGGER keep_user_anonymize_acknowledgement BEFORE UPDATE OR DELETE ON identity_api_keys.user_anonymize_acknowledgements
 FOR EACH ROW EXECUTE FUNCTION identity_api_keys.keep_user_anonymize_acknowledgement();
CREATE TRIGGER keep_user_anonymize_acknowledgements BEFORE TRUNCATE ON identity_api_keys.user_anonymize_acknowledgements
 FOR EACH STATEMENT EXECUTE FUNCTION identity_api_keys.keep_user_anonymize_acknowledgement();`
