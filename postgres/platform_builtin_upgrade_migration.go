package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PlatformBuiltinUpgradeMigrationSource appends the built-in catalog upgrade
// history: one immutable row per UpgradeBuiltins command, recording the
// revision it found, the revision it left, the built-in statements it gave
// the built-in role and the built-in statements whose body it replaced. It adds one new empty table. Base must include
// PlatformCatalogMigrationSource; install it before running UpgradeBuiltins.
type PlatformBuiltinUpgradeMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s PlatformBuiltinUpgradeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "platform_builtin_upgrade_migration"}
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
	var catalog bool
	for _, m := range history {
		if m.Version() >= s.Version {
			return nil, invalid
		}
		catalog = catalog || m.Name() == "identity_platform_catalog"
	}
	if !catalog {
		return nil, invalid
	}
	m, err := migrations.NewMigration(s.Version, "identity_platform_builtin_upgrades", migrations.TransactionModeDefault, platformBuiltinUpgradeSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), m), nil
}

// An upgrade that found nothing to change leaves the revision as it was, so
// policy_version equals from_policy_version and added and replaced are empty.
const platformBuiltinUpgradeSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity.platform_builtin_upgrades(
 command_id text COLLATE "C" PRIMARY KEY CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND command_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 global_authority_id text COLLATE "C" NOT NULL REFERENCES identity.platform_authorities(global_authority_id),
 operator identity.directory_id NOT NULL,
 from_policy_version bigint NOT NULL CHECK(from_policy_version>0),
 policy_version bigint NOT NULL,
 added jsonb NOT NULL CHECK(jsonb_typeof(added)='array' AND jsonb_array_length(added)<=256),
 replaced jsonb NOT NULL CHECK(jsonb_typeof(replaced)='array' AND jsonb_array_length(replaced)<=256),
 upgraded_at timestamptz NOT NULL,
 CHECK((policy_version=from_policy_version AND jsonb_array_length(added)=0 AND jsonb_array_length(replaced)=0)
  OR (policy_version=from_policy_version+1 AND jsonb_array_length(added)+jsonb_array_length(replaced)>0)),
 FOREIGN KEY(global_authority_id,policy_version) REFERENCES identity.platform_policy_versions(global_authority_id,policy_version)
);
CREATE TRIGGER platform_builtin_upgrades_immutable BEFORE UPDATE OR DELETE ON identity.platform_builtin_upgrades FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_builtin_upgrades_no_truncate BEFORE TRUNCATE ON identity.platform_builtin_upgrades FOR EACH STATEMENT EXECUTE FUNCTION identity.platform_catalog_history_immutable();
REVOKE UPDATE, DELETE, TRUNCATE ON identity.platform_builtin_upgrades FROM PUBLIC;`
