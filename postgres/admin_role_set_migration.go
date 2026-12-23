package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// AdminRoleAssignmentMigrationSource appends the administrative user role
// assignment schema. It adds two new empty tables and changes no existing
// table, row or owner. Base must include the installed identity user history.
// Install it before selecting AdminRoleService.
type AdminRoleAssignmentMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s AdminRoleAssignmentMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "admin_role_assignment_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, invalid
	}
	for _, m := range history {
		if m.Version() >= s.Version {
			return nil, invalid
		}
	}
	m, err := migrations.NewMigration(s.Version, "identity_admin_role_assignments", migrations.TransactionModeDefault, adminRoleAssignmentSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), m), nil
}

// The users row's authority_version is the single assignment epoch; the
// current table holds no version. The update history keeps each original
// command's committed sets and resulting epoch for exact replay and recovery.
// Both tables are new and empty, so only the foreign keys take a brief lock on
// identity.users, bounded by lock_timeout.
const adminRoleAssignmentSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity.user_role_assignments(
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 role_ids jsonb NOT NULL CHECK(jsonb_typeof(role_ids)='array' AND jsonb_array_length(role_ids)<=128),
 statement_ids jsonb NOT NULL CHECK(jsonb_typeof(statement_ids)='array' AND jsonb_array_length(statement_ids)<=256),
 updated_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,user_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id)
);
-- Catalog rewrites find holders of one ID with @>; the table is new and
-- empty, so the indexes build in this transaction without CONCURRENTLY.
-- They are plain GIN on the ID arrays, not tenant-scoped: a library
-- migration may not install an extension such as btree_gin. Rewrites are rare
-- administrative drains of at most 100 users per call, so a lookup that
-- matches other tenants' holders first and filters by tenant_id is accepted.
CREATE INDEX user_role_assignments_role_ids_gin ON identity.user_role_assignments USING gin(role_ids jsonb_path_ops);
CREATE INDEX user_role_assignments_statement_ids_gin ON identity.user_role_assignments USING gin(statement_ids jsonb_path_ops);
CREATE TABLE identity.user_role_assignment_updates(
 command_id text COLLATE "C" PRIMARY KEY CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND command_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 actor_id identity.directory_id NOT NULL,
 authority_version identity.version NOT NULL,
 role_ids jsonb NOT NULL CHECK(jsonb_typeof(role_ids)='array' AND jsonb_array_length(role_ids)<=128),
 statement_ids jsonb NOT NULL CHECK(jsonb_typeof(statement_ids)='array' AND jsonb_array_length(statement_ids)<=256),
 committed_at timestamptz NOT NULL,
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id)
);`
