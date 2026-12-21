package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// EmailOTPPasswordResetMigrationSource appends the exact selected email-code
// reset operation to existing credential replacement evidence. Base must retain
// every installed replacement/reset/phone/admin suffix. Version reserves two
// consecutive unused versions: bounded metadata expansion, then validation.
// Install both before selecting the native workflow. Existing rows/checksums,
// writers and recovery ownership are unchanged; no backfill or down exists.
// Reverting code leaves compatible schema and retained selected receipts.
type EmailOTPPasswordResetMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load returns owned forward history without I/O. Invalid, nil, colliding or
// overflowing composition returns no partial history; cancellation and errors
// from Base are preserved. The application's existing migration runner owns
// transaction lifetime and application; callers must not mutate Base concurrently.
func (s EmailOTPPasswordResetMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, invalidCredentialReset()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, invalidCredentialReset()
	}
	for _, old := range history {
		if old.Version() >= s.Version {
			return nil, invalidCredentialReset()
		}
	}
	expand, err := migrations.NewMigration(s.Version, "identity_email_otp_password_reset_receipt_expand", migrations.TransactionModeDefault, emailOTPResetReceiptExpandSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.Version+1, "identity_email_otp_password_reset_receipt_validate", migrations.TransactionModeDefault, emailOTPResetReceiptValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate), nil
}

const emailOTPResetReceiptExpandSQL = `SET LOCAL lock_timeout='1s';
ALTER TABLE identity.credential_replacements
 DROP CONSTRAINT credential_replacements_operation_check,
 ADD CONSTRAINT credential_replacements_operation_check CHECK(operation IN ('identity.password.change','identity.password.reset-complete','identity.phone.password-reset-complete','identity.admin.user-password-set','identity.otp.password-reset')) NOT VALID;
`

const emailOTPResetReceiptValidateSQL = `SET LOCAL lock_timeout='1s';
ALTER TABLE identity.credential_replacements VALIDATE CONSTRAINT credential_replacements_operation_check;
`
