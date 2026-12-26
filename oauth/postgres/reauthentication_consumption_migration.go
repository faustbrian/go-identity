package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ReauthenticationConsumptionMigrationSource extends the OAuth-owned proof
// records installed by ReauthenticationMigrationSource. Allocate two permanent
// versions after that history and commit each step separately through the
// existing migration runner before enabling protected first-password use.
// Nullable metadata preserves old producers and retained records. Expansion
// takes only bounded metadata locks; validation scans in its later transaction.
// Older proofs without an original RP pointer remain readable but cannot be
// consumed. The producer must supply the original canonical start-command ID;
// no pointer is inferred or backfilled from historical output.
// No proof, password, provider, session or refresh state is rewritten, and no
// destructive downgrade is provided.
type ReauthenticationConsumptionMigrationSource struct {
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ReauthenticationConsumptionMigrationSource{}

// Load returns the forward-only expansion and separately committed validation
// without I/O. It does not install or activate a protected-operation service.
func (s ReauthenticationConsumptionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_reauthentication_consumption_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	schema := rpQuotedSchema(s.Schema)
	expand, err := migrations.NewMigration(s.Version, "identity_oauth_reauthentication_consumption", migrations.TransactionModeDefault, strings.ReplaceAll(oauthReauthenticationConsumptionSchemaSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_oauth_reauthentication_consumption_validate", migrations.TransactionModeDefault, strings.ReplaceAll(oauthReauthenticationConsumptionValidationSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const oauthReauthenticationConsumptionSchemaSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.reauthentication_records
 ADD COLUMN origin_transaction_id text COLLATE "C",
 ADD COLUMN consumed_command_id bytea,
 ADD COLUMN consumed_purpose text COLLATE "C",
 ADD COLUMN consumed_at timestamptz,
 ADD CONSTRAINT reauthentication_consumption_complete CHECK (
  (origin_transaction_id IS NULL OR (octet_length(origin_transaction_id)=22
   AND origin_transaction_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
   AND origin_transaction_id<>'AAAAAAAAAAAAAAAAAAAAAA'))
  AND ((consumed_command_id IS NULL AND consumed_purpose IS NULL AND consumed_at IS NULL)
  OR (consumed_command_id IS NOT NULL AND octet_length(consumed_command_id)=16
   AND consumed_command_id<>decode('00000000000000000000000000000000','hex')
   AND consumed_command_id<>command_id
   AND origin_transaction_id IS NOT NULL
   AND consumed_purpose IS NOT NULL AND consumed_purpose='identity.password.set'
   AND consumed_at IS NOT NULL AND isfinite(consumed_at)
   AND consumed_at>='0001-01-01 00:00:00+00'::timestamptz
   AND consumed_at<'10000-01-01 00:00:00+00'::timestamptz))) NOT VALID;
CREATE FUNCTION @schema@.guard_reauthentication_consumption() RETURNS trigger
LANGUAGE plpgsql AS $guard$
BEGIN
 IF num_nonnulls(OLD.consumed_command_id,OLD.consumed_purpose,OLD.consumed_at)=0
  AND num_nonnulls(NEW.consumed_command_id,NEW.consumed_purpose,NEW.consumed_at)=3
  AND ROW(NEW.proof_id,NEW.tenant_id,NEW.user_id,NEW.command_id,NEW.purpose,NEW.record,NEW.origin_transaction_id)
   IS NOT DISTINCT FROM ROW(OLD.proof_id,OLD.tenant_id,OLD.user_id,OLD.command_id,OLD.purpose,OLD.record,OLD.origin_transaction_id) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'immutable OAuth reauthentication evidence' USING ERRCODE='23514';
END;
$guard$;
CREATE TRIGGER reauthentication_consumption_guard BEFORE UPDATE
 ON @schema@.reauthentication_records FOR EACH ROW
 EXECUTE FUNCTION @schema@.guard_reauthentication_consumption();`

const oauthReauthenticationConsumptionValidationSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.reauthentication_records
 VALIDATE CONSTRAINT reauthentication_consumption_complete;`
