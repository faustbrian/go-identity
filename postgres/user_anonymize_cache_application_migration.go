package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeCacheApplicationMigrationSource enables the distinct Valkey
// session consumer in the existing identity owner's application history. Apply
// after UserAnonymizeSessionApplicationMigrationSource. It retains existing
// rows, the original frozen-consumer foreign key and the immutable guard.
type UserAnonymizeCacheApplicationMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeCacheApplicationMigrationSource{}

// Load supplies forward-only expansion and validation transactions. The first
// change only replaces the stricter check with the exact two-consumer guard;
// validating existing rows does not hold the expansion's metadata lock.
func (s UserAnonymizeCacheApplicationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_cache_application_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_user_anonymize_cache_application", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='5s';
ALTER TABLE identity.user_anonymize_consumer_applications
 ADD CONSTRAINT user_anonymize_consumer_applications_supported_owner
 CHECK(consumer_id IN ('identity/session','identity/session/valkey')) NOT VALID,
 DROP CONSTRAINT user_anonymize_consumer_applications_consumer_id_check;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_user_anonymize_cache_application_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='5s';
ALTER TABLE identity.user_anonymize_consumer_applications VALIDATE CONSTRAINT user_anonymize_consumer_applications_supported_owner;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}
