package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OneTapUserAnonymizeMigrationSource adds the identity/oauth/onetap consumer's
// generation-bound signed acknowledgement table in the One Tap schema. It
// erases nothing itself and selects no writer. Install after
// OneTapLinkCallbackGrantMigrationSource and the identity user-anonymization
// cascade migration; the step refuses to run without them. Install
// OneTapUserAnonymizeUserIndexMigrationSource in its own history after it.
// Version must be unused forward history. Rollback retains it.
type OneTapUserAnonymizeMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = OneTapUserAnonymizeMigrationSource{}

// Load returns the single transactional step without I/O.
func (s OneTapUserAnonymizeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_onetap_user_anonymize_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(oneTapUserAnonymizeSchemaSQL, "@schema@", rpQuotedSchema(s.Schema))
	migration, err := migrations.NewMigration(s.Version, "identity_oauth_onetap_user_anonymize", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{migration}, nil
}

// The acknowledgement table is new and empty, so it builds in one bounded
// transaction; the grants table is not and keeps its rows, so its user index
// builds concurrently in OneTapUserAnonymizeUserIndexMigrationSource.
const oneTapUserAnonymizeSchemaSQL = `SET LOCAL lock_timeout='5s';
DO $$
BEGIN
 IF to_regclass('identity.user_anonymize_consumers') IS NULL THEN
  RAISE EXCEPTION 'install the identity user-anonymization cascade migration before the One Tap anonymization consumer';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=to_regclass('@schema@.onetap_callback_grants') AND attname='origin_user_id' AND NOT attisdropped) THEN
  RAISE EXCEPTION 'install OneTapLinkCallbackGrantMigrationSource before the One Tap anonymization consumer';
 END IF;
END $$;
CREATE TABLE @schema@.onetap_user_anonymize_acknowledgements(
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/oauth/onetap' CHECK(consumer_id='identity/oauth/onetap'),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION @schema@.keep_onetap_user_anonymize_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'One Tap user anonymization acknowledgement is immutable' USING ERRCODE='23514';
END;
$guard$;
CREATE TRIGGER onetap_user_anonymize_acknowledgement_guard
 BEFORE UPDATE OR DELETE ON @schema@.onetap_user_anonymize_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_onetap_user_anonymize_acknowledgement();`

// OneTapUserAnonymizeUserIndexMigrationSource builds the per-user lookup of
// One Tap link custody that the consumer's erasure reads. Grant rows persist
// after their custody ends, so the index builds concurrently outside any
// transaction and never blocks One Tap starts or callbacks. Install it in its
// own history after OneTapUserAnonymizeMigrationSource. A failed build leaves
// an invalid index, which callers must treat as not installed; drop it before
// retrying. Version must be unused forward history. Rollback retains it.
type OneTapUserAnonymizeUserIndexMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = OneTapUserAnonymizeUserIndexMigrationSource{}

// Load returns the single non-transactional step without I/O.
func (s OneTapUserAnonymizeUserIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_onetap_user_anonymize_index_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(oneTapUserAnonymizeUserIndexSQL, "@schema@", rpQuotedSchema(s.Schema))
	migration, err := migrations.NewMigration(s.Version, "identity_oauth_onetap_user_anonymize_user_index", migrations.TransactionModeNone, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{migration}, nil
}

const oneTapUserAnonymizeUserIndexSQL = `CREATE INDEX CONCURRENTLY onetap_callback_grants_origin_user ON @schema@.onetap_callback_grants(tenant_id,origin_user_id)
 WHERE origin_user_id IS NOT NULL;`
