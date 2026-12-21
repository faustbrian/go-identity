package anonymouspostgres

import (
	"context"
	"math"
	"strings"

	"github.com/faustbrian/go-identity/anonymous"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UpgradeDisplayNameMigrationSource expands the installed collision CHECK for
// exactly one noncredential KeepSource display-name decision. Install after
// UpgradeCollisionMigrationSource. Existing history and array/order/uniqueness
// constraints remain unchanged. The new CHECK enforces new writes immediately;
// NOT VALID avoids scanning the populated journal while holding the DDL lock.
// Old valid KeepTarget records imply the expanded predicate. Run the separate
// validation suffix before selecting the feature; no backfill or erase occurs.
type UpgradeDisplayNameMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// UpgradeDisplayNameValidationMigrationSource validates the expanded CHECK in a
// distinct migration/transaction, after the metadata expansion. Reverting code
// leaves both suffixes installed; no destructive down migration is provided.
type UpgradeDisplayNameValidationMigrationSource struct {
	Schema  string
	Version migrations.Version
}

func displayNameMigration(ctx context.Context, schema string, version migrations.Version, name, sql string) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(schema) || version == 0 || version > migrations.Version(math.MaxInt64) {
		return nil, anonymous.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(version, name, migrations.TransactionModeDefault, strings.ReplaceAll(sql, "@schema@", pgx.Identifier{schema}.Sanitize()), "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

// Load returns the forward-only metadata expansion without IO. The existing
// runner owns permanent schema/version ordering and its bounded transaction.
func (s UpgradeDisplayNameMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return displayNameMigration(ctx, s.Schema, s.Version, "identity_anonymous_upgrade_display_name", upgradeDisplayNameSQL)
}

// Load returns the separate forward-only validation without IO. Run after the
// expansion commits, before opting in to KeepSource display-name transfers.
func (s UpgradeDisplayNameValidationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return displayNameMigration(ctx, s.Schema, s.Version, "identity_anonymous_upgrade_display_name_validate", upgradeDisplayNameValidationSQL)
}

const upgradeDisplayNameSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.upgrades
 DROP CONSTRAINT upgrades_collision_scope_v1,
 ADD CONSTRAINT upgrades_display_name_scope_v1 CHECK(
  merge_fields<@ARRAY['identifier.email','identifier.phone','identifier.username','profile.display_name']::text[] AND
  (cardinality(merge_fields)<1 OR merge_dispositions[1]=2 OR (merge_fields[1]='profile.display_name' AND merge_dispositions[1]=1)) AND
  (cardinality(merge_fields)<2 OR merge_dispositions[2]=2 OR (merge_fields[2]='profile.display_name' AND merge_dispositions[2]=1)) AND
  (cardinality(merge_fields)<3 OR merge_dispositions[3]=2 OR (merge_fields[3]='profile.display_name' AND merge_dispositions[3]=1)) AND
  (cardinality(merge_fields)<4 OR merge_dispositions[4]=2 OR (merge_fields[4]='profile.display_name' AND merge_dispositions[4]=1))
 ) NOT VALID;`

const upgradeDisplayNameValidationSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.upgrades VALIDATE CONSTRAINT upgrades_display_name_scope_v1;`
