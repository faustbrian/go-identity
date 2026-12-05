package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-identity/i18n"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePreferenceMigrationSource expands the installed preference
// schema without erasing any existing payload. Install all four ordered phases
// before selecting the anonymization contributor. Ordinary preference writers
// remain compatible throughout expansion. Validation scans under PostgreSQL's
// non-write-blocking validation lock; cutover takes only a bounded metadata
// lock, and the final partial index builds outside a transaction. Reverting
// worker code retains progress and erased dispositions; there is no data-loss
// down migration or independent retry-history pruning.
type UserAnonymizePreferenceMigrationSource struct {
	AddVersion      migrations.Version
	ValidateVersion migrations.Version
	CutoverVersion  migrations.Version
	IndexVersion    migrations.Version
}

// Load returns additive, validation, metadata-cutover and concurrent-index
// phases without I/O. The composition owns permanent migration allocations.
func (s UserAnonymizePreferenceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.AddVersion == 0 || s.AddVersion >= s.ValidateVersion || s.ValidateVersion >= s.CutoverVersion || s.CutoverVersion >= s.IndexVersion || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, i18n.PreferenceInputError{}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var result []migrations.Migration
	for _, phase := range []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.AddVersion, "identity_i18n_anonymize_preference_expand", migrations.TransactionModeDefault, userAnonymizePreferenceExpandSQL},
		{s.ValidateVersion, "identity_i18n_anonymize_preference_validate", migrations.TransactionModeDefault, userAnonymizePreferenceValidateSQL},
		{s.CutoverVersion, "identity_i18n_anonymize_preference_cutover", migrations.TransactionModeDefault, userAnonymizePreferenceCutoverSQL},
		{s.IndexVersion, "identity_i18n_anonymize_preference_payload_index", migrations.TransactionModeNone, userAnonymizePreferenceIndexSQL},
	} {
		migration, err := migrations.NewMigration(phase.version, phase.name, phase.mode, phase.sql, "")
		if err != nil {
			return nil, i18n.PreferenceUnavailableError{}
		}
		result = append(result, migration)
	}
	return result, nil
}

const userAnonymizePreferenceExpandSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_i18n.preferences ADD CONSTRAINT preferences_anonymization_state_check
 CHECK((version=0 AND locale='' AND notice_version=0) OR
 (version>0 AND notice_version>0 AND (locale<>'' OR closed))) NOT VALID;
ALTER TABLE identity_i18n.preference_updates ADD COLUMN erased boolean NOT NULL DEFAULT false;
ALTER TABLE identity_i18n.preference_updates ADD CONSTRAINT preference_updates_erasure_state_check
 CHECK((erased AND locale IS NULL) OR (NOT erased AND locale IS NOT NULL)) NOT VALID;
CREATE TABLE identity_i18n.user_anonymize_preferences (
 tenant_id identity.directory_id NOT NULL,
 subject_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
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
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id),
 CHECK((state='pending' AND occurred_at IS NULL AND key_version IS NULL AND acknowledgement IS NULL) OR
 (state IN ('applied','not-applicable') AND occurred_at IS NOT NULL AND key_version IS NOT NULL AND acknowledgement IS NOT NULL)),
 CHECK(state<>'not-applicable' OR NOT preference_present),
 CHECK(state='pending' OR erased_through_checkpoint=prior_checkpoint),
 CHECK(preference_present OR (prior_preference_version=0 AND prior_checkpoint=0))
);
CREATE FUNCTION identity_i18n.keep_user_anonymize_preference() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR OLD.acknowledgement IS NOT NULL THEN
  RAISE EXCEPTION 'preference anonymization checkpoint is immutable' USING ERRCODE='23514';
 END IF;
 IF NEW.erased_through_checkpoint<OLD.erased_through_checkpoint OR
    (to_jsonb(NEW)-ARRAY['erased_through_checkpoint','state','occurred_at','key_version','acknowledgement']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['erased_through_checkpoint','state','occurred_at','key_version','acknowledgement']) THEN
  RAISE EXCEPTION 'preference anonymization binding is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER user_anonymize_preference_guard BEFORE UPDATE OR DELETE
 ON identity_i18n.user_anonymize_preferences FOR EACH ROW
 EXECUTE FUNCTION identity_i18n.keep_user_anonymize_preference();`

const userAnonymizePreferenceValidateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_i18n.preferences VALIDATE CONSTRAINT preferences_anonymization_state_check;
ALTER TABLE identity_i18n.preference_updates VALIDATE CONSTRAINT preference_updates_erasure_state_check;`

const userAnonymizePreferenceCutoverSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_i18n.preferences DROP CONSTRAINT preferences_check1;
ALTER TABLE identity_i18n.preference_updates ALTER COLUMN locale DROP NOT NULL;`

// The predicate excludes already-erased history, so late batches do not scan
// an ever-growing prefix of retained command records.
const userAnonymizePreferenceIndexSQL = `CREATE INDEX CONCURRENTLY preference_updates_live_payload_subject_idx
 ON identity_i18n.preference_updates(tenant_id,subject_id,checkpoint) WHERE NOT erased`
