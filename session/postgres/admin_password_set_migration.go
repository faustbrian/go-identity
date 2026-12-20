package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// AdminPasswordSetMigrationSource supplies only session-owned effect evidence
// for the exact administrative operation. It changes no legacy reset history.
type AdminPasswordSetMigrationSource struct {
	Schema  string
	Version migrations.Version
}

func (s AdminPasswordSetMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "admin_password_set_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(passwordResetSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	sql = strings.ReplaceAll(sql, "password_resets", "admin_password_sets")
	sql = strings.ReplaceAll(sql, "identity.password.reset-complete", "identity.admin.user-password-set")
	m, err := migrations.NewMigration(s.Version, "identity_admin_password_set_sessions", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}
