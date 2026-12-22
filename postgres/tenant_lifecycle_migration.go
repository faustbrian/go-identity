package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// TenantLifecycleMigrationSource appends the tenant disable/restore journal to
// a history already containing DirectoryAuthorityMigrationSource. Apply it
// before composing a TenantLifecycleExecutor. It adds one empty table: no
// backfill, no change to existing tenant rows, and no destructive downgrade.
type TenantLifecycleMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = TenantLifecycleMigrationSource{}

// Load supplies immutable forward-only SQL without accessing a database.
func (s TenantLifecycleMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "tenant_lifecycle_migration"}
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
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, invalid
		}
	}
	forward, err := migrations.NewMigration(s.Version, "identity_tenant_lifecycle", migrations.TransactionModeDefault, tenantLifecycleSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), forward), nil
}

// One immutable row per committed transition. The short lock timeout bounds
// acquisition of the foreign-key lock on the existing tenant authority table.
// (tenant_id, after_version) is unique, so two transitions can never claim the
// same successor even if the version CAS were bypassed.
const tenantLifecycleSQL = `SET LOCAL lock_timeout = '2s';
CREATE TABLE identity.tenant_lifecycle_transitions (
 command_id bytea PRIMARY KEY CHECK (octet_length(command_id)=16),
 tenant_id identity.directory_id NOT NULL REFERENCES identity.tenant_authorities(tenant_id),
 operation text COLLATE "C" NOT NULL CHECK (operation IN ('identity.tenant.disable','identity.tenant.restore')),
 before_version identity.version NOT NULL,
 after_version identity.version NOT NULL CHECK (after_version=before_version+1),
 enabled_after boolean NOT NULL CHECK (enabled_after=(operation='identity.tenant.restore')),
 actor_id text COLLATE "C" NOT NULL CHECK (octet_length(actor_id) BETWEEN 1 AND 128),
 actor_epoch identity.version NOT NULL,
 UNIQUE (tenant_id,after_version)
);
CREATE FUNCTION identity.keep_tenant_lifecycle_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'tenant lifecycle transitions are immutable';
END $$;
CREATE TRIGGER keep_tenant_lifecycle_transition BEFORE UPDATE OR DELETE ON identity.tenant_lifecycle_transitions
 FOR EACH ROW EXECUTE FUNCTION identity.keep_tenant_lifecycle_transition();`
