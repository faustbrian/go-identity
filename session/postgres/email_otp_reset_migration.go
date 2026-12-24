package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// EmailOTPPasswordResetMigrationSource widens the existing session-reset
// evidence CHECK, preserving ordinary email and phone purposes and constraint
// identity. Install after PasswordResetMigrationSource and, when selected,
// PhonePasswordResetMigrationSource. Version allocates two unused consecutive
// versions. Apply both before enabling selected code-reset traffic. Existing
// migration SQL/checksums and rows are untouched; no backfill is required.
// Expansion does not scan rows and waits at most five seconds for its ACCESS
// EXCLUSIVE lock. Separate validation permits ordinary reads/writes. Reverting
// code leaves this compatible expansion installed. No destructive downgrade is
// supplied.
type EmailOTPPasswordResetMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// Load returns separate forward expansion and validation steps without IO.
// Invalid schema/allocation or a nil/canceled context returns no partial history.
func (s EmailOTPPasswordResetMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_email_otp_password_reset_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	statements := []struct{ name, sql string }{
		{"identity_email_otp_password_reset_session_expand", emailOTPPasswordResetSessionExpandSQL},
		{"identity_email_otp_password_reset_session_validate", emailOTPPasswordResetSessionValidateSQL},
	}
	result := make([]migrations.Migration, 0, len(statements))
	for i, statement := range statements {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), statement.name, migrations.TransactionModeDefault, strings.ReplaceAll(statement.sql, "@schema@", pgx.Identifier{s.Schema}.Sanitize()), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// #nosec G101 -- migration or guard SQL, not a credential.
const emailOTPPasswordResetSessionExpandSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE @schema@.password_resets
DROP CONSTRAINT password_resets_purpose_check,
ADD CONSTRAINT password_resets_purpose_check CHECK(purpose IN ('identity.password.reset-complete','identity.phone.password-reset-complete','identity.otp.password-reset')) NOT VALID;
`

// #nosec G101 -- migration or guard SQL, not a credential.
const emailOTPPasswordResetSessionValidateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE @schema@.password_resets VALIDATE CONSTRAINT password_resets_purpose_check;
`
