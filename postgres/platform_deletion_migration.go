package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PlatformDeletionMigrationSource appends the platform catalog deletion
// history: one row when a delete marks a role or statement retiring, with its
// disposition, and one when the item is removed. Both tables are new, empty
// and append-only. Base must include PlatformCatalogMigrationSource; install
// it before deletes run.
type PlatformDeletionMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s PlatformDeletionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "platform_deletion_migration"}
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
	m, err := migrations.NewMigration(s.Version, "identity_platform_deletions", migrations.TransactionModeDefault, platformDeletionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), m), nil
}

// A start names the item version the delete began from; a finish completes
// exactly one start. A deleted role ID is never reused, so an item and version
// identify one deletion.
const platformDeletionSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity.platform_deletion_starts(
 global_authority_id text COLLATE "C" NOT NULL,
 kind text NOT NULL CHECK(kind IN ('role','statement')),
 item_id text COLLATE "C" NOT NULL CHECK(item_id ~ '^[!-~]{1,128}$'),
 from_version bigint NOT NULL CHECK(from_version>0),
 replacement text COLLATE "C" CHECK(replacement IS NULL OR (kind='role' AND replacement ~ '^[!-~]{1,128}$' AND replacement<>item_id)),
 detach_from_roles boolean NOT NULL CHECK(NOT detach_from_roles OR kind='statement'),
 command_id text COLLATE "C" NOT NULL,
 policy_version bigint NOT NULL,
 PRIMARY KEY(global_authority_id,kind,item_id,from_version),
 FOREIGN KEY(global_authority_id,policy_version) REFERENCES identity.platform_policy_versions(global_authority_id,policy_version)
);
CREATE TABLE identity.platform_deletion_finishes(
 global_authority_id text COLLATE "C" NOT NULL,
 kind text NOT NULL,
 item_id text COLLATE "C" NOT NULL,
 from_version bigint NOT NULL,
 command_id text COLLATE "C" NOT NULL,
 policy_version bigint NOT NULL,
 PRIMARY KEY(global_authority_id,kind,item_id,from_version),
 FOREIGN KEY(global_authority_id,kind,item_id,from_version) REFERENCES identity.platform_deletion_starts(global_authority_id,kind,item_id,from_version),
 FOREIGN KEY(global_authority_id,policy_version) REFERENCES identity.platform_policy_versions(global_authority_id,policy_version)
);
CREATE TRIGGER platform_deletion_starts_immutable BEFORE UPDATE OR DELETE ON identity.platform_deletion_starts FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_deletion_starts_no_truncate BEFORE TRUNCATE ON identity.platform_deletion_starts FOR EACH STATEMENT EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_deletion_finishes_immutable BEFORE UPDATE OR DELETE ON identity.platform_deletion_finishes FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_deletion_finishes_no_truncate BEFORE TRUNCATE ON identity.platform_deletion_finishes FOR EACH STATEMENT EXECUTE FUNCTION identity.platform_catalog_history_immutable();
REVOKE UPDATE, DELETE, TRUNCATE ON identity.platform_deletion_starts, identity.platform_deletion_finishes FROM PUBLIC;`
