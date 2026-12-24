package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeConsumerOwnerMigrationSource widens the kernel owner-application
// history once to admit every frozen anonymization consumer, so each consumer's
// application service adds no further widening of its own. Apply it after
// UserAnonymizeMFAApplicationMigrationSource, whose supported-owner constraint
// it replaces. Existing rows, immutable history and frozen-consumer foreign
// keys remain unchanged; a row still needs its consumer's application service.
//
// Ordering: the session, session-cache, locale and MFA application migration
// sources each replace the allowance with their own shorter list. None of them
// may ever be applied after this source; doing so would silently narrow the
// allowance back to three or four consumers. Composition must refuse that
// order, and readiness must call RequireUserAnonymizeConsumerOwners.
type UserAnonymizeConsumerOwnerMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies metadata-only expansion and an independently transactional
// validation. Both bound their lock wait to two seconds. No acknowledgement is
// created, reinterpreted or erased. The history is forward only.
func (s UserAnonymizeConsumerOwnerMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_consumer_owner_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	owners := make([]string, 0, len(identity.UserAnonymizeConsumers()))
	for _, consumer := range identity.UserAnonymizeConsumers() {
		owners = append(owners, "'"+consumer+"'")
	}
	expand, err := migrations.NewMigration(s.Version, "identity_user_anonymize_consumer_owners", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
LOCK TABLE identity.user_anonymize_consumer_applications IN ACCESS EXCLUSIVE MODE;
`+userAnonymizeConsumerOwnerGuardSQL+`ALTER TABLE identity.user_anonymize_consumer_applications RENAME CONSTRAINT
 user_anonymize_consumer_applications_supported_owner TO user_anonymize_consumer_applications_previous_owner;
ALTER TABLE identity.user_anonymize_consumer_applications
 ADD CONSTRAINT user_anonymize_consumer_applications_supported_owner
 CHECK(consumer_id IN (`+strings.Join(owners, ",")+`)) NOT VALID,
 DROP CONSTRAINT user_anonymize_consumer_applications_previous_owner;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_user_anonymize_consumer_owners_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.user_anonymize_consumer_applications VALIDATE CONSTRAINT user_anonymize_consumer_applications_supported_owner;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

// userAnonymizeConsumerOwnerGuardSQL requires the installed allowance to be
// exactly the validated four-consumer check the MFA application history left.
// An empty temporary relation lets PostgreSQL deparse both checks itself.
const userAnonymizeConsumerOwnerGuardSQL = `CREATE TEMP TABLE identity_user_anonymize_consumer_owner_guard (
 consumer_id text COLLATE "C",
 CONSTRAINT expected CHECK(consumer_id IN ('identity/session','identity/session/valkey','identity/i18n','identity/mfa'))
) ON COMMIT DROP;
DO $identity_user_anonymize_consumer_owner_guard$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint actual
  JOIN pg_catalog.pg_constraint expected ON expected.conrelid='pg_temp.identity_user_anonymize_consumer_owner_guard'::pg_catalog.regclass AND expected.conname='expected'
  WHERE actual.conrelid='identity.user_anonymize_consumer_applications'::pg_catalog.regclass
  AND actual.conname='user_anonymize_consumer_applications_supported_owner' AND actual.contype='c' AND actual.convalidated
  AND pg_catalog.pg_get_expr(actual.conbin,actual.conrelid)=pg_catalog.pg_get_expr(expected.conbin,expected.conrelid)
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='user anonymization owner allowance is not the validated MFA predecessor';
 END IF;
END
$identity_user_anonymize_consumer_owner_guard$;
DROP TABLE pg_temp.identity_user_anonymize_consumer_owner_guard;
`
