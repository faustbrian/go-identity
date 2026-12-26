package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMigrationSource prepares the "identity/oauth" consumer of user
// anonymization in the installed RP schema. It lets a retained provider token
// set become a terminal crypto-erased tombstone: the ciphertext is removed and
// the row, with its user, account, provider and origin linkage, is kept with
// the erasure's reason, 16-byte cascade source, time and the erased
// ciphertext's SHA-256. It also adds the generation-bound signed
// acknowledgement table. It erases nothing itself and selects no writer.
//
// Install after TokenVaultMigrationSource, UnlinkRevocationMigrationSource and
// the identity user-anonymization cascade migration; the expansion refuses to
// run without the cascade. Version and Version+1 must be unused forward
// history. The validation phase must commit before UserAnonymization is
// selected. Rollback retains this forward history.
type UserAnonymizeMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeMigrationSource{}

// Load returns separate transactional expand and validation phases without I/O.
func (s UserAnonymizeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_user_anonymize_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	statements := []struct{ name, sql string }{
		{"identity_oauth_user_anonymize", oauthUserAnonymizeSchemaSQL},
		{"identity_oauth_user_anonymize_validate", oauthUserAnonymizeValidationSQL},
	}
	history := make([]migrations.Migration, 0, len(statements))
	for index, statement := range statements {
		sql := strings.ReplaceAll(statement.sql, "@schema@", rpQuotedSchema(s.Schema))
		migration, err := migrations.NewMigration(s.Version+migrations.Version(index), statement.name, migrations.TransactionModeDefault, sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, migration)
	}
	return history, nil
}

// Adding a column with a constant default and dropping NOT NULL are
// metadata-only. Every existing row is retained with its ciphertext, so the
// NOT VALID check holds for them and validation needs no rewrite.
// #nosec G101 -- schema migration SQL, not a credential.
const oauthUserAnonymizeSchemaSQL = `SET LOCAL lock_timeout='5s';
DO $$
BEGIN
 IF to_regclass('identity.user_anonymize_consumers') IS NULL THEN
  RAISE EXCEPTION 'install the identity user-anonymization cascade migration before the OAuth anonymization consumer';
 END IF;
 IF to_regclass('@schema@.unlink_revocations') IS NULL THEN
  RAISE EXCEPTION 'install UnlinkRevocationMigrationSource before the OAuth anonymization consumer';
 END IF;
END $$;
ALTER TABLE @schema@.token_sets
 ADD COLUMN local_disposition text COLLATE "C" NOT NULL DEFAULT 'retained',
 ADD COLUMN erasure_reason text COLLATE "C",
 ADD COLUMN erasure_source bytea,
 ADD COLUMN erasure_at timestamptz,
 ADD COLUMN erasure_ciphertext_digest bytea,
 ALTER COLUMN token_ciphertext DROP NOT NULL,
 ADD CONSTRAINT token_sets_erasure_check CHECK(
  (local_disposition='retained' AND token_ciphertext IS NOT NULL AND erasure_reason IS NULL
   AND erasure_source IS NULL AND erasure_at IS NULL AND erasure_ciphertext_digest IS NULL)
  OR (local_disposition='erased' AND token_ciphertext IS NULL AND erasure_reason='user-anonymized'
   AND erasure_source IS NOT NULL AND octet_length(erasure_source)=16
   AND erasure_at IS NOT NULL AND isfinite(erasure_at)
   AND erasure_ciphertext_digest IS NOT NULL AND octet_length(erasure_ciphertext_digest)=32)) NOT VALID;
CREATE FUNCTION @schema@.keep_token_set_erasure() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.local_disposition<>'retained' THEN
   RAISE EXCEPTION 'new provider token custody must begin retained' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.local_disposition='erased' THEN
  RAISE EXCEPTION 'erased provider token custody must retain its original row' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND NEW.local_disposition='erased' AND (
   (to_jsonb(NEW)-ARRAY['token_ciphertext','local_disposition','erasure_reason','erasure_source','erasure_at','erasure_ciphertext_digest'])
    IS DISTINCT FROM
   (to_jsonb(OLD)-ARRAY['token_ciphertext','local_disposition','erasure_reason','erasure_source','erasure_at','erasure_ciphertext_digest'])
   OR NEW.erasure_ciphertext_digest IS DISTINCT FROM sha256(OLD.token_ciphertext)) THEN
  RAISE EXCEPTION 'invalid provider token erasure' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN
  RETURN OLD;
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER token_set_erasure_guard
 BEFORE INSERT OR UPDATE OR DELETE ON @schema@.token_sets FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_token_set_erasure();
CREATE TABLE @schema@.user_anonymize_acknowledgements(
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/oauth' CHECK(consumer_id='identity/oauth'),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION @schema@.keep_user_anonymize_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'OAuth user anonymization acknowledgement is immutable' USING ERRCODE='23514';
END;
$guard$;
CREATE TRIGGER user_anonymize_acknowledgement_guard
 BEFORE UPDATE OR DELETE ON @schema@.user_anonymize_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_user_anonymize_acknowledgement();`

// #nosec G101 -- schema migration SQL, not a credential.
const oauthUserAnonymizeValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE @schema@.token_sets VALIDATE CONSTRAINT token_sets_erasure_check;`
