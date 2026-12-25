package passwordpostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeEmailOTPResetCompletionOriginsMigrationSource supplies one
// opt-in concurrent index after the complete selected native password material
// history. Allocate an unused permanent Version. Run outside a transaction;
// ordinary reads/writes remain available, although the build uses I/O/WAL and
// may wait for old transactions. No backfill or destructive downgrade is added.
// A failed build may leave an invalid index; drop that exact index concurrently
// before retrying. Keep it installed while selected discovery is enabled.
type UserAnonymizeEmailOTPResetCompletionOriginsMigrationSource struct{ Version migrations.Version }

// Load supplies the forward-only index without I/O or changing prior history.
func (s UserAnonymizeEmailOTPResetCompletionOriginsMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_password_email_otp_reset_origins_index", migrations.TransactionModeNone, userAnonymizeEmailOTPResetCompletionOriginsIndexSQL, "")
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	return []migrations.Migration{step}, nil
}

const userAnonymizeEmailOTPResetCompletionOriginsIndexSQL = `CREATE INDEX CONCURRENTLY replacements_user_anonymize_email_otp_reset_origins ON identity_password.replacements(tenant_id,user_id,command_id) WHERE purpose='identity.otp.password-reset';`
