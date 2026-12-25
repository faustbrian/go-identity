package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// AdminMFAResetApprovalMigrationSource explicitly selects the additive native
// approval custody table. Allocate Version permanently after the installed
// identity and MFA base histories and apply it before selecting approval capture
// or reset readers. This source neither selects itself nor changes predecessor
// migrations, authenticates an approver or enables an operation. It supplies no
// backfill or destructive downgrade; runtime rollback may retain the table.
type AdminMFAResetApprovalMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = AdminMFAResetApprovalMigrationSource{}

// Load returns the existing exact forward-only native migration without IO or
// partial history. The caller's bounded migration runner owns execution.
func (s AdminMFAResetApprovalMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "mfa_admin_reset_approval_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	step, err := newAdminMFAResetApprovalMigration(s.Version)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}
