package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeMigrationSource adds the identity/risk anonymization
// checkpoint to Schema. Install it after the risk schema and the kernel
// UserAnonymizeCascadeMigrationSource, before selecting a
// UserAnonymizeContributor. It only adds a table, since the evidence subject
// indexes already exist; there is no data-loss down migration.
type UserAnonymizeMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeMigrationSource{}

// Load returns the single step without I/O.
func (s UserAnonymizeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "risk_user_anonymize_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(userAnonymizeCheckpointSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_risk_user_anonymize_checkpoint", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

// userAnonymizeCheckpointSQL keys one row per cascade generation. The kernel
// owns the cascade and consumer rows it references.
const userAnonymizeCheckpointSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE @schema@.user_anonymizations (
 tenant_id text COLLATE "C" NOT NULL CHECK(tenant_id ~ '^[!-~]{1,128}$'),
 user_id text COLLATE "C" NOT NULL CHECK(user_id ~ '^[!-~]{1,128}$'),
 cascade_id text COLLATE "C" NOT NULL,
 generation numeric NOT NULL CHECK(generation>=1 AND generation<=18446744073709551615 AND scale(generation)=0),
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/risk' CHECK(consumer_id='identity/risk'),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 command_id text COLLATE "C" NOT NULL CHECK(command_id ~ '^[A-Za-z0-9_-]{22}$'),
 privacy_epoch numeric NOT NULL CHECK(privacy_epoch>=1 AND privacy_epoch<=18446744073709551615 AND scale(privacy_epoch)=0),
 present boolean NOT NULL,
 erased numeric NOT NULL DEFAULT 0 CHECK(erased>=0 AND erased<18446744073709551615 AND scale(erased)=0),
 state text COLLATE "C" NOT NULL CHECK(state IN ('pending','applied','not-applicable')),
 occurred_at timestamptz CHECK(isfinite(occurred_at)),
 key_version bigint CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 UNIQUE(tenant_id,user_id,privacy_epoch),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id),
 CHECK((state='pending' AND occurred_at IS NULL AND key_version IS NULL AND acknowledgement IS NULL) OR
 (state IN ('applied','not-applicable') AND occurred_at IS NOT NULL AND key_version IS NOT NULL AND acknowledgement IS NOT NULL)),
 CHECK(state<>'not-applicable' OR (NOT present AND erased=0)),
 CHECK(state<>'applied' OR present),
 CHECK(present OR erased=0)
);
CREATE FUNCTION @schema@.keep_user_anonymization() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR OLD.acknowledgement IS NOT NULL THEN
  RAISE EXCEPTION 'risk anonymization checkpoint is immutable' USING ERRCODE='23514';
 END IF;
 IF NEW.erased<OLD.erased OR
    (to_jsonb(NEW)-ARRAY['erased','state','occurred_at','key_version','acknowledgement']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['erased','state','occurred_at','key_version','acknowledgement']) THEN
  RAISE EXCEPTION 'risk anonymization binding is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER user_anonymization_guard BEFORE UPDATE OR DELETE
 ON @schema@.user_anonymizations FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_user_anonymization();`
