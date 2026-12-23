package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PlatformRoleImpactMigrationSource appends the platform role update impact
// history: the assignment count each role update observed when it committed,
// which later state cannot reproduce. It adds one new empty append-only
// table. Base must include PlatformCatalogMigrationSource and
// AdminRoleAssignmentMigrationSource; install it before role updates run.
type PlatformRoleImpactMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s PlatformRoleImpactMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "platform_role_impact_migration"}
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
	m, err := migrations.NewMigration(s.Version, "identity_platform_role_impacts", migrations.TransactionModeDefault, platformRoleImpactSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), m), nil
}

// Each row belongs to exactly one role version after the first and is as
// immutable as that version; the catalog's history trigger function guards it.
const platformRoleImpactSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity.platform_role_impacts(
 global_authority_id text COLLATE "C" NOT NULL,
 role_id text COLLATE "C" NOT NULL,
 version bigint NOT NULL CHECK(version>1),
 assignments integer NOT NULL CHECK(assignments BETWEEN 0 AND 1000),
 truncated boolean NOT NULL,
 PRIMARY KEY(global_authority_id,role_id,version),
 FOREIGN KEY(global_authority_id,role_id,version) REFERENCES identity.platform_role_versions(global_authority_id,role_id,version)
);
CREATE TRIGGER platform_role_impacts_immutable BEFORE UPDATE OR DELETE ON identity.platform_role_impacts FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_role_impacts_no_truncate BEFORE TRUNCATE ON identity.platform_role_impacts FOR EACH STATEMENT EXECUTE FUNCTION identity.platform_catalog_history_immutable();
REVOKE UPDATE, DELETE, TRUNCATE ON identity.platform_role_impacts FROM PUBLIC;`
