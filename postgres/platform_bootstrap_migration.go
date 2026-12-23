package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PlatformBootstrapMigrationSource appends the platform administrator
// bootstrap record: at most one row per deployment, written by the one
// bootstrap command and never changed, which disables bootstrap after use.
// It adds one new empty table. Base must include PlatformCatalogMigrationSource
// and AdminRoleAssignmentMigrationSource.
type PlatformBootstrapMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s PlatformBootstrapMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "platform_bootstrap_migration"}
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
	m, err := migrations.NewMigration(s.Version, "identity_platform_bootstraps", migrations.TransactionModeDefault, platformBootstrapSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), m), nil
}

const platformBootstrapSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity.platform_bootstraps(
 global_authority_id text COLLATE "C" PRIMARY KEY REFERENCES identity.platform_authorities(global_authority_id),
 command_id text COLLATE "C" NOT NULL UNIQUE CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'),
 administrator identity.directory_id NOT NULL,
 roles jsonb NOT NULL CHECK(jsonb_typeof(roles)='array' AND jsonb_array_length(roles) BETWEEN 1 AND 128),
 catalog_policy_version bigint NOT NULL CHECK(catalog_policy_version>0),
 user_authority_version identity.version NOT NULL,
 audit_event_id text NOT NULL CHECK(octet_length(audit_event_id) BETWEEN 1 AND 128),
 used_at timestamptz NOT NULL
);
CREATE TRIGGER platform_bootstraps_immutable BEFORE UPDATE OR DELETE ON identity.platform_bootstraps FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_bootstraps_no_truncate BEFORE TRUNCATE ON identity.platform_bootstraps FOR EACH STATEMENT EXECUTE FUNCTION identity.platform_catalog_history_immutable();
REVOKE UPDATE, DELETE, TRUNCATE ON identity.platform_bootstraps FROM PUBLIC;`
