package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePhoneResetCompletionOutputMigrationSource extends the existing
// reset disposal guard to the exact native phone-reset completion purpose.
// Install after the password owner's phone replacement and validated email
// reset output histories. This contains no data update or new worker.
type UserAnonymizePhoneResetCompletionOutputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies a bounded metadata change and separate constraint validation.
// The original reset marker and already installed histories remain intact.
func (s UserAnonymizePhoneResetCompletionOutputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_phone_reset_completion_output_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_phone_reset_output_disposition_composing", migrations.TransactionModeDefault, phoneResetCompletionOutputComposingSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_phone_reset_output_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_password_reset_output_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const storedResetOutputPurposesSQL = ` IN ('` + passwordResetCompletionOutputPurpose + `','` + phoneResetCompletionOutputPurpose + `')`

// Both exact operations use the same terminal profile-2 marker. Only the
// closed purpose predicate widens. The original admission, hold, row shape
// and privilege checks still execute in the same trigger for either profile.
const phoneResetCompletionOutputDispositionSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands
 DROP CONSTRAINT identity_password_reset_output_disposition_shape,
` + resetCompletionOutputShapeBeforePurposeSQL + `purpose` + storedResetOutputPurposesSQL + resetCompletionOutputShapeAfterPurposeSQL + `
CREATE OR REPLACE FUNCTION` + resetCompletionOutputGuardBeforePurposeSQL + `OLD.purpose` + storedResetOutputPurposesSQL + resetCompletionOutputGuardAfterPurposeSQL + passwordResetCompletionOutputImmutableBeforePurposeSQL + `OLD.purpose` + storedResetOutputPurposesSQL + resetCompletionOutputImmutableAfterPurposeSQL
