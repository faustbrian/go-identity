package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-identity/i18n"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// DeletionPreferenceMigrationSource appends an empty checkpoint table after
// the existing preference erasure-storage expansion and native M37 deletion
// schema. It does not alter preference payloads, anonymization history or
// native cascade authority. Install before enabling the deletion contributor.
// Foreign-key metadata locks have a two-second transaction-local bound.
// Reverting code retains checkpoints; destructive down/pruning is unsupported.
type DeletionPreferenceMigrationSource struct{ Version migrations.Version }

// Load returns the immutable additive selected phase without IO. The caller
// allocates its permanent version in the existing migration owner's history.
func (s DeletionPreferenceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, i18n.PreferenceInputError{}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_i18n_deletion_preferences", migrations.TransactionModeDefault, deletionPreferenceSchemaSQL, "")
	if err != nil {
		return nil, i18n.PreferenceUnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

const deletionPreferenceSchemaSQL = `SET LOCAL lock_timeout='2s';
CREATE TABLE identity_i18n.deletion_preferences (
 tenant_id identity.directory_id NOT NULL,
 subject_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL CHECK(generation=1),
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/i18n' CHECK(consumer_id='identity/i18n'),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 command_id identity.directory_id NOT NULL,
 privacy_epoch identity.version NOT NULL,
 prior_preference_version numeric NOT NULL CHECK(prior_preference_version>=0 AND prior_preference_version<=18446744073709551615 AND scale(prior_preference_version)=0),
 prior_checkpoint numeric NOT NULL CHECK(prior_checkpoint>=prior_preference_version AND prior_checkpoint<18446744073709551615 AND scale(prior_checkpoint)=0),
 erased_through_checkpoint numeric NOT NULL DEFAULT 0 CHECK(erased_through_checkpoint>=0 AND erased_through_checkpoint<=prior_checkpoint AND scale(erased_through_checkpoint)=0),
 checkpoint identity.version NOT NULL CHECK(checkpoint=prior_checkpoint+1),
 preference_present boolean NOT NULL,
 state text COLLATE "C" NOT NULL CHECK(state IN ('pending','applied','not-applicable')),
 occurred_at timestamptz CHECK(isfinite(occurred_at)),
 key_version bigint CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 UNIQUE(tenant_id,subject_id,privacy_epoch),
 FOREIGN KEY(tenant_id,subject_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.deletion_consumers(tenant_id,cascade_id,generation,consumer_id),
 CHECK((state='pending' AND occurred_at IS NULL AND key_version IS NULL AND acknowledgement IS NULL) OR
 (state IN ('applied','not-applicable') AND occurred_at IS NOT NULL AND key_version IS NOT NULL AND acknowledgement IS NOT NULL)),
 CHECK(state<>'not-applicable' OR NOT preference_present),
 CHECK(state='pending' OR erased_through_checkpoint=prior_checkpoint),
 CHECK(preference_present OR (prior_preference_version=0 AND prior_checkpoint=0))
);
CREATE FUNCTION identity_i18n.keep_deletion_preference() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR OLD.acknowledgement IS NOT NULL THEN
  RAISE EXCEPTION 'preference deletion checkpoint is immutable' USING ERRCODE='23514';
 END IF;
 IF NEW.erased_through_checkpoint<OLD.erased_through_checkpoint OR
    (to_jsonb(NEW)-ARRAY['erased_through_checkpoint','state','occurred_at','key_version','acknowledgement']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['erased_through_checkpoint','state','occurred_at','key_version','acknowledgement']) THEN
  RAISE EXCEPTION 'preference deletion binding is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER deletion_preference_guard BEFORE UPDATE OR DELETE
 ON identity_i18n.deletion_preferences FOR EACH ROW
 EXECUTE FUNCTION identity_i18n.keep_deletion_preference();`
