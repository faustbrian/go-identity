package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeLocaleApplicationMigrationSource expands the existing owner
// history to include locale after the cache application schema (which does not
// require a cache worker). It retains prior rows and the same immutable and
// frozen-consumer guards. Apply both forward phases before enabling locale.
type UserAnonymizeLocaleApplicationMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load returns the metadata-only expansion and independent validation. The
// supported-owner name stays stable for the older session/cache readers.
func (s UserAnonymizeLocaleApplicationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_locale_application_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_user_anonymize_locale_application", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='5s';
ALTER TABLE identity.user_anonymize_consumer_applications RENAME CONSTRAINT
 user_anonymize_consumer_applications_supported_owner TO user_anonymize_consumer_applications_previous_owner;
ALTER TABLE identity.user_anonymize_consumer_applications
 ADD CONSTRAINT user_anonymize_consumer_applications_supported_owner
 CHECK(consumer_id IN ('identity/session','identity/session/valkey','identity/i18n')) NOT VALID,
 DROP CONSTRAINT user_anonymize_consumer_applications_previous_owner;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_user_anonymize_locale_application_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='5s';
ALTER TABLE identity.user_anonymize_consumer_applications VALIDATE CONSTRAINT user_anonymize_consumer_applications_supported_owner;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}
