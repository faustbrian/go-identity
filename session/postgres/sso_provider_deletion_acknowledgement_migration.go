package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// SSOProviderDeletionAcknowledgementMigrationSource adds the session owner's
// terminal checkpoint and signed receipt. Apply the caller-allocated Version
// after the session base schema and identity command journal. No provider
// storage or prior session data is read or modified. Rolling back the binary
// leaves any acknowledged checkpoint intact.
type SSOProviderDeletionAcknowledgementMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = SSOProviderDeletionAcknowledgementMigrationSource{}

// Load constructs one forward-only migration without I/O.
func (s SSOProviderDeletionAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_sso_provider_deletion_acknowledgement_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(ssoProviderDeletionAcknowledgementSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	step, err := migrations.NewMigration(s.Version, "identity_session_sso_provider_deletion_acknowledgements", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

// This is the unique terminal session checkpoint for a generation, not a
// second journal. The existing command owns its original outcome; losing the
// session payload or rebuilding application processes does not alter it.
const ssoProviderDeletionAcknowledgementSchemaSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.sso_provider_deletion_acknowledgements (
 tenant_id @schema@.scope_id NOT NULL,
 organization_id @schema@.scope_id NOT NULL,
 provider_id @schema@.scope_id NOT NULL,
 cascade_id bytea NOT NULL CHECK(octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex')),
 generation @schema@.version NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16 AND command_id<>decode(repeat('00',16),'hex')),
 purpose text COLLATE "C" NOT NULL DEFAULT 'identity.sso.provider-deletion.session-ack'
  CHECK(purpose='identity.sso.provider-deletion.session-ack'),
 sp_revision bigint NOT NULL CHECK(sp_revision>0),
 idp_revision bigint CHECK(idp_revision>0),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(command_id,tenant_id,purpose) REFERENCES identity.commands(command_id,tenant_id,purpose)
);
CREATE FUNCTION @schema@.keep_sso_provider_deletion_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'provider deletion session acknowledgement is immutable'
  USING ERRCODE='23514', CONSTRAINT='sso_provider_deletion_acknowledgement_guard';
END;
$guard$;
CREATE TRIGGER sso_provider_deletion_acknowledgement_guard
 BEFORE UPDATE OR DELETE ON @schema@.sso_provider_deletion_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_sso_provider_deletion_acknowledgement();`
