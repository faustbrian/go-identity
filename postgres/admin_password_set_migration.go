package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// AdminPasswordSetMigrationSource appends the administrative operation to the
// existing credential replacement evidence. It changes no legacy migration,
// key, row or owner. Base must include the installed replacement history.
type AdminPasswordSetMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s AdminPasswordSetMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalidCredentialReplacement()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, invalidCredentialReplacement()
	}
	for _, m := range history {
		if m.Version() >= s.Version {
			return nil, invalidCredentialReplacement()
		}
	}
	m, err := migrations.NewMigration(s.Version, "identity_admin_password_set", migrations.TransactionModeDefault, adminPasswordSetSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), m), nil
}

const adminPasswordSetSQL = `SET LOCAL lock_timeout='1s';
ALTER TABLE identity.credential_replacements
 DROP CONSTRAINT credential_replacements_operation_check,
 ADD CONSTRAINT credential_replacements_operation_check CHECK(operation IN ('identity.password.change','identity.password.reset-complete','identity.phone.password-reset-complete','identity.admin.user-password-set')) NOT VALID;
`
