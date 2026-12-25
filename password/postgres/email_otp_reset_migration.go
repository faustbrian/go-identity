package passwordpostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// EmailOTPPasswordResetMigrationSource extends the canonical material purpose
// CHECK after the native reset and every selected phone/admin suffix. Version
// reserves two consecutive unused versions. Existing rows/history stay intact.
// Expansion takes a brief ACCESS EXCLUSIVE lock with a five-second lock bound;
// validation is separate and permits reads/writes. Apply both before selected
// traffic. Reverting code leaves compatible schema; no backfill or destructive
// downgrade exists. No new credential table, writer or recovery path is added.
type EmailOTPPasswordResetMigrationSource struct{ Version migrations.Version }

func (s EmailOTPPasswordResetMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "password_email_otp_reset_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_password_email_otp_reset_material_expand", migrations.TransactionModeDefault, emailOTPResetMaterialExpandSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.Version+1, "identity_password_email_otp_reset_material_validate", migrations.TransactionModeDefault, emailOTPResetMaterialValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const emailOTPResetMaterialExpandSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_password.replacements
DROP CONSTRAINT replacements_purpose_check,
ADD CONSTRAINT replacements_purpose_check CHECK(purpose IN ('identity.password.change','identity.password.reset-complete','identity.phone.password-reset-complete','identity.admin.user-password-set','identity.otp.password-reset')) NOT VALID;
`

const emailOTPResetMaterialValidateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_password.replacements VALIDATE CONSTRAINT replacements_purpose_check;
`
