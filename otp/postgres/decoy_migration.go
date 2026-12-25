package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// DecoyMigrationSource adds never-delivered decoy challenges for suppressed
// sends. A decoy row lives in the ordinary challenges table, so signin charges
// it through the same counted comparison as a real challenge, but the database
// itself refuses to let it verify: guard_otp_decoy forbids any reservation,
// consumer custody or metered check on a decoy, and the marker cannot change.
// Challenge DELETE stays refused by the unchanged guard_challenge except for a
// decoy past its expiry and grace, which PurgeExpiredOTPDecoys removes.
// Install after MigrationSource and ConsumingMigrationSource with two
// distinct permanently allocated versions: Version, then Version+1 builds the
// purge index concurrently. A failed concurrent build leaves an invalid index
// that IF NOT EXISTS keeps; RequireDecoyStorage then fails closed until an
// operator drops otp_decoy_expiry and reruns Version+1. Load is pure,
// forward-only and bounded.
type DecoyMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = DecoyMigrationSource{}

// Load returns the decoy extension and its concurrent purge index.
func (s DecoyMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "otp_decoy_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	m, err := migrations.NewMigration(s.Version, "identity_otp_decoy_challenges", migrations.TransactionModeDefault, strings.ReplaceAll(decoySchemaSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	index, err := migrations.NewMigration(s.Version+1, "identity_otp_decoy_purge_index", migrations.TransactionModeNone, strings.ReplaceAll(decoyIndexSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m, index}, nil
}

// decoyGraceSQL is how long an expired decoy is kept before it may be purged.
const decoyGraceSQL = `interval '1 day'`

const decoySchemaSQL = `SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='30s';
ALTER TABLE @schema@.challenges ADD COLUMN decoy boolean NOT NULL DEFAULT false;

CREATE FUNCTION @schema@.guard_otp_decoy() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.decoy AND (NEW.state<>'issued' OR NEW.checks<>0 OR NEW.consumer_command_id IS NOT NULL) THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP decoy custody conflict';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.decoy IS DISTINCT FROM OLD.decoy THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP decoy marker immutable';
 END IF;
 IF NEW.decoy AND (NEW.state NOT IN('issued','exhausted','expired','revoked') OR NEW.checks<>0 OR NEW.consumer_command_id IS NOT NULL) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP decoy cannot verify';
 END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER otp_challenge_decoy_guard BEFORE INSERT OR UPDATE ON @schema@.challenges FOR EACH ROW EXECUTE FUNCTION @schema@.guard_otp_decoy();

-- guard_challenge keeps its body: the same function now guards INSERT and
-- UPDATE, and DELETE through a second trigger that only an expired decoy
-- past its grace skips.
DROP TRIGGER otp_challenge_guard ON @schema@.challenges;
CREATE TRIGGER otp_challenge_guard BEFORE INSERT OR UPDATE ON @schema@.challenges FOR EACH ROW EXECUTE FUNCTION @schema@.guard_challenge();
CREATE TRIGGER otp_challenge_delete_guard BEFORE DELETE ON @schema@.challenges FOR EACH ROW
 WHEN (NOT (OLD.decoy AND OLD.expires_at < pg_catalog.clock_timestamp() - ` + decoyGraceSQL + `))
 EXECUTE FUNCTION @schema@.guard_challenge();`

const decoyIndexSQL = `CREATE INDEX CONCURRENTLY IF NOT EXISTS otp_decoy_expiry ON @schema@.challenges(expires_at,tenant_id,challenge_id) WHERE decoy;`
