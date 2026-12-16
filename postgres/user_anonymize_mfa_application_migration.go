package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMFAApplicationMigrationSource expands the existing kernel owner
// history after both locale application phases. Existing rows, immutable
// history and frozen-consumer foreign keys remain unchanged. Apply both phases
// in an earlier schema rollout before enabling the MFA application consumer.
type UserAnonymizeMFAApplicationMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies metadata-only expansion and independently transactional
// validation. No existing acknowledgement is created, reinterpreted or erased.
// Disabling application code leaves the forward-only history intact.
func (s UserAnonymizeMFAApplicationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_mfa_application_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_user_anonymize_mfa_application", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='5s';
ALTER TABLE identity.user_anonymize_consumer_applications RENAME CONSTRAINT
 user_anonymize_consumer_applications_supported_owner TO user_anonymize_consumer_applications_previous_owner;
ALTER TABLE identity.user_anonymize_consumer_applications
 ADD CONSTRAINT user_anonymize_consumer_applications_supported_owner
 CHECK(consumer_id IN ('identity/session','identity/session/valkey','identity/i18n','identity/mfa')) NOT VALID,
 DROP CONSTRAINT user_anonymize_consumer_applications_previous_owner;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_user_anonymize_mfa_application_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='5s';
ALTER TABLE identity.user_anonymize_consumer_applications VALIDATE CONSTRAINT user_anonymize_consumer_applications_supported_owner;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}
