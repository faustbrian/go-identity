package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeConsumerAbsenceMigrationSource lets an owner application row
// record that a frozen consumer was never composed in this graph instead of
// carrying its signed acknowledgement. It adds absence_reason and makes the
// acknowledgement digest and evidence key version nullable, paired so a row
// holds either an acknowledgement or the reason 'never-composed', never both.
// Apply it after UserAnonymizeConsumerOwnerMigrationSource. Existing rows keep
// their acknowledgement; the history is forward only.
type UserAnonymizeConsumerAbsenceMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies a metadata-only expansion and an independently transactional
// validation, each bounding its lock wait to two seconds. The expansion is the
// step that introduces the column, so it checks that the acknowledgement
// columns are still the original NOT NULL pair.
func (s UserAnonymizeConsumerAbsenceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_consumer_absence_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_user_anonymize_consumer_absence", migrations.TransactionModeDefault, userAnonymizeConsumerAbsenceExpandSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_user_anonymize_consumer_absence_validate", migrations.TransactionModeDefault, userAnonymizeConsumerAbsenceValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const userAnonymizeConsumerAbsenceExpandSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity.user_anonymize_consumer_applications IN ACCESS EXCLUSIVE MODE;
DO $identity_user_anonymize_consumer_absence$
BEGIN
 IF (SELECT count(*) FROM pg_catalog.pg_attribute
  WHERE attrelid='identity.user_anonymize_consumer_applications'::pg_catalog.regclass
  AND attname IN ('acknowledgement_digest','evidence_key_version') AND attnotnull AND NOT attisdropped)<>2 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='user anonymization application acknowledgement is not the original required pair';
 END IF;
END
$identity_user_anonymize_consumer_absence$;
ALTER TABLE identity.user_anonymize_consumer_applications
 ADD COLUMN absence_reason text COLLATE "C",
 ALTER COLUMN acknowledgement_digest DROP NOT NULL,
 ALTER COLUMN evidence_key_version DROP NOT NULL,
 ADD CONSTRAINT user_anonymize_consumer_applications_absence CHECK (
  ((absence_reason IS NULL AND acknowledgement_digest IS NOT NULL AND evidence_key_version IS NOT NULL)
  OR (absence_reason='never-composed' AND acknowledgement_digest IS NULL AND evidence_key_version IS NULL)) IS TRUE) NOT VALID;`

const userAnonymizeConsumerAbsenceValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.user_anonymize_consumer_applications VALIDATE CONSTRAINT user_anonymize_consumer_applications_absence;`
