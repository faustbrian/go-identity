package postgres

import (
	"context"
	"math"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// AdminUserDeleteMigrationSource lets identity.deletion_cascades hold an
// administrator's deletion admission and adds its original receipt table.
// Version widens the cascade operation and makes request_key nullable only
// for the admin operation, both as NOT VALID constraints, and creates the
// empty receipt table; ValidationVersion validates the two constraints in a
// later transaction. Base must include DeletionMigrationSource and
// AdminRoleAssignmentMigrationSource. Install both before selecting
// AdminUserDeleteService.
type AdminUserDeleteMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

func (s AdminUserDeleteMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "admin_user_delete_migration"}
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
	var deletion, roles bool
	for _, m := range history {
		if m.Version() >= s.Version {
			return nil, invalid
		}
		deletion = deletion || m.Name() == "identity_deletion_admission"
		roles = roles || m.Name() == "identity_admin_role_assignments"
	}
	if !deletion || !roles {
		return nil, invalid
	}
	admit, err := migrations.NewMigration(s.Version, "identity_admin_user_deletions", migrations.TransactionModeDefault, adminUserDeleteSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_admin_user_deletions_validate", migrations.TransactionModeDefault, adminUserDeleteValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(slices.Clone(history), admit, validate), nil
}

// The cascade table's constraints change as metadata only: the replaced
// operation check and the new request_key check are NOT VALID, and dropping
// NOT NULL scans nothing. Every existing row is a self-service confirmation
// with a request key, so validation in the next migration succeeds. The
// receipt table is new and empty; its foreign keys take brief locks bounded by
// lock_timeout.
const adminUserDeleteSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity.deletion_cascades
 DROP CONSTRAINT deletion_cascades_operation_check,
 ADD CONSTRAINT deletion_cascades_operation_check CHECK(operation IN ('identity.deletion.confirm','identity.admin.user-delete')) NOT VALID,
 ALTER COLUMN request_key DROP NOT NULL,
 ADD CONSTRAINT deletion_cascades_request_key_scope_check CHECK((operation='identity.deletion.confirm')=(request_key IS NOT NULL)) NOT VALID;
CREATE TABLE identity.admin_user_deletions(
 tenant_id identity.directory_id NOT NULL,
 command_key bytea NOT NULL CHECK(octet_length(command_key)=16),
 operation text COLLATE "C" NOT NULL CHECK(operation='identity.admin.user-delete'),
 user_id identity.directory_id NOT NULL,
 actor_id identity.directory_id NOT NULL CHECK(actor_id<>user_id),
 reason text NOT NULL CHECK(octet_length(reason) BETWEEN 1 AND 512),
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL CHECK(generation=1),
 user_version identity.version NOT NULL,
 authority_version identity.version NOT NULL,
 privacy_epoch identity.version NOT NULL,
 legal_hold boolean NOT NULL,
 legal_hold_version identity.version NOT NULL,
 retention_policy_version identity.version NOT NULL,
 prior_status text COLLATE "C" NOT NULL CHECK(prior_status IN ('active','suspended','banned')),
 prior_status_expires_at timestamptz CHECK(prior_status_expires_at IS NULL OR (isfinite(prior_status_expires_at) AND prior_status<>'active')),
 committed_at timestamptz NOT NULL CHECK(isfinite(committed_at)),
 PRIMARY KEY(tenant_id,command_key),
 UNIQUE(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,operation,command_key) REFERENCES identity.commands(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,cascade_id,generation) REFERENCES identity.deletion_cascades(tenant_id,cascade_id,generation)
);`

const adminUserDeleteValidateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity.deletion_cascades VALIDATE CONSTRAINT deletion_cascades_operation_check;
ALTER TABLE identity.deletion_cascades VALIDATE CONSTRAINT deletion_cascades_request_key_scope_check;`
