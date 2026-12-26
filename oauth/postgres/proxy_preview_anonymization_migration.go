package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ProxyPreviewAnonymizationMigrationSource adds the "identity/oauth/proxy"
// consumer's generation-bound signed acknowledgement table to the preview
// OAuth schema. Install after ProxyPreviewBindingMigrationSource and the
// identity user-anonymization cascade migration; the step refuses to run
// without them. The applied consumer also needs
// ProxyPreviewAssociationMigrationSource; the not-applicable one does not. It
// changes no existing table. Forward-only.
type ProxyPreviewAnonymizationMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = ProxyPreviewAnonymizationMigrationSource{}

// Load returns one transactional migration without I/O.
func (s ProxyPreviewAnonymizationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_preview_anonymization_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "identity_oauth_proxy_user_anonymize", migrations.TransactionModeDefault,
		strings.ReplaceAll(proxyPreviewAnonymizationSchemaSQL, "@schema@", rpQuotedSchema(s.Schema)), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

const proxyPreviewAnonymizationSchemaSQL = `SET LOCAL lock_timeout='5s';
DO $$
BEGIN
 IF to_regclass('identity.user_anonymize_consumers') IS NULL THEN
  RAISE EXCEPTION 'install the identity user-anonymization cascade migration before the OAuth proxy anonymization consumer';
 END IF;
 IF to_regclass('@schema@.proxy_preview_bindings') IS NULL THEN
  RAISE EXCEPTION 'install the preview binding history before the OAuth proxy anonymization consumer';
 END IF;
END $$;
CREATE TABLE @schema@.proxy_user_anonymize_acknowledgements(
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/oauth/proxy' CHECK(consumer_id='identity/oauth/proxy'),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION @schema@.keep_proxy_user_anonymize_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'OAuth proxy user anonymization acknowledgement is immutable' USING ERRCODE='23514';
END;
$guard$;
CREATE TRIGGER proxy_user_anonymize_acknowledgement_guard
 BEFORE UPDATE OR DELETE ON @schema@.proxy_user_anonymize_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_proxy_user_anonymize_acknowledgement();`
