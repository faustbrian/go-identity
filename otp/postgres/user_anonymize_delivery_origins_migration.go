package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeDeliveryOriginsMigrationSource installs the optional immutable
// native recipient projection after IssuanceMigrationSource and delivery's
// base migration. Apply it before enabling discovery. Existing issuance stays
// readable and replayable, and is never backfilled or classified by address.
// Load is pure, concurrent-safe and forward-only. Reverting code leaves this
// additive empty-or-populated projection intact; dropping it loses provenance.
type UserAnonymizeDeliveryOriginsMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeDeliveryOriginsMigrationSource{}

// Load returns bounded-lock installation SQL. Only a new table and its index
// are built; no historical challenge or delivery rows are scanned or changed.
func (s UserAnonymizeDeliveryOriginsMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "otp_delivery_origins_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(userAnonymizeDeliveryOriginsSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_otp_delivery_origins", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

const userAnonymizeDeliveryOriginsSQL = `SET LOCAL lock_timeout='2s';
CREATE TABLE @schema@.user_anonymize_delivery_origins (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 command_purpose text COLLATE "C" NOT NULL CHECK(command_purpose='identity.otp.send'),
 command_fingerprint bytea NOT NULL CHECK(octet_length(command_fingerprint)=32),
 command_generation identity.version NOT NULL,
 challenge_id identity.directory_id NOT NULL,
 effect_id text COLLATE "C" NOT NULL CHECK(effect_id ~ '^[0-9a-f]{64}$'),
 effect_index integer NOT NULL CHECK(effect_index=0),
 PRIMARY KEY(tenant_id,command_id),
 UNIQUE(tenant_id,challenge_id),
 UNIQUE(tenant_id,effect_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,challenge_id) REFERENCES @schema@.challenges(tenant_id,challenge_id),
 FOREIGN KEY(tenant_id,command_purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id)
);
CREATE INDEX otp_delivery_origins_user ON @schema@.user_anonymize_delivery_origins(tenant_id,user_id,command_id);
CREATE FUNCTION @schema@.guard_delivery_origin() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP delivery origin is immutable';
END
$guard$;
CREATE TRIGGER otp_delivery_origin_immutable BEFORE UPDATE OR DELETE ON @schema@.user_anonymize_delivery_origins
 FOR EACH ROW EXECUTE FUNCTION @schema@.guard_delivery_origin();
CREATE TRIGGER otp_delivery_origin_no_truncate BEFORE TRUNCATE ON @schema@.user_anonymize_delivery_origins
 FOR EACH STATEMENT EXECUTE FUNCTION @schema@.guard_delivery_origin();
`
