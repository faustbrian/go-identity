package postgres

import (
	"context"
	"math"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeFenceMigrationSource appends separate install and validation
// steps to a history with the native status and privacy admission columns.
// Apply both before enabling any destructive admission writer. The constraint
// fences older status-only writers without changing the user status enum or
// rewriting existing rows. It never creates or completes an anonymization.
type UserAnonymizeFenceMigrationSource struct {
	Base              migrations.Source
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeFenceMigrationSource{}

// Load supplies owned forward-only history without database access. It refuses
// a missing, duplicated or substituted native prerequisite and an overlapping
// successor version. The underlying source's cancellation is preserved.
func (s UserAnonymizeFenceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_fence_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	var previous migrations.Version
	var status, privacy bool
	for _, migration := range history {
		if migration.Version() <= previous || migration.Version() >= s.Version {
			return nil, invalid
		}
		previous = migration.Version()
		switch migration.Name() {
		case "identity_status_admission":
			if status || migration.UpSQL() != statusSchemaSQL || migration.DownSQL() != "" || migration.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			status = true
		case "identity_privacy_admission":
			if !status || privacy || migration.UpSQL() != privacyAdmissionSQL || migration.DownSQL() != "" || migration.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			privacy = true
		case "identity_user_anonymize_fence", "identity_user_anonymize_fence_validate":
			return nil, invalid
		}
	}
	if !privacy {
		return nil, invalid
	}
	install, err := migrations.NewMigration(s.Version, "identity_user_anonymize_fence", migrations.TransactionModeDefault, userAnonymizeFenceSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_user_anonymize_fence_validate", migrations.TransactionModeDefault, userAnonymizeFenceValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(slices.Clone(history), install, validate), nil
}

// Installation constrains all new writes immediately, including old binaries
// that update status without reading privacy disposition. The later validation
// scans existing rows without retaining the exclusive installation lock.
const userAnonymizeFenceSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE identity.users ADD CONSTRAINT identity_users_privacy_active_requires_idle
 CHECK (status <> 'active' OR privacy_disposition = 'idle') NOT VALID;`

const userAnonymizeFenceValidateSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE identity.users VALIDATE CONSTRAINT identity_users_privacy_active_requires_idle;`
