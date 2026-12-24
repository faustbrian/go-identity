package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-identity/apikey"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationMigrationSource adds the signed anonymization
// acknowledgements of the identity/apikey and identity/apikey/valkey
// consumers, after the native key history and the kernel's user
// anonymization consumer history. Rows are written once and never changed.
type UserAnonymizationMigrationSource struct{ Version migrations.Version }

func (s UserAnonymizationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, apikey.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_api_keys_user_anonymize_acknowledgements", migrations.TransactionModeDefault, userAnonymizationSQL, "")
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	return []migrations.Migration{step}, nil
}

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
 FOR EACH ROW EXECUTE FUNCTION identity_api_keys.keep_user_anonymize_acknowledgement();`
