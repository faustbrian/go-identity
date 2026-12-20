package anonymouspostgres

import (
	"context"
	"math"
	"strings"

	"github.com/faustbrian/go-identity/anonymous"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UpgradeCollisionMigrationSource appends explicit target-preserving collision
// decisions after UpgradeMigrationSource. Existing no-conflict/display-name
// journals remain valid. Install this suffix before selecting identifier
// collisions; older binaries still fail closed on unsupported plans.
// This profile never transfers or verifies guest contacts or credentials.
type UpgradeCollisionMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// Load returns one forward-only suffix without IO. Schema and Version are
// permanent installation inputs; the existing migration runner owns ordering.
func (s UpgradeCollisionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, anonymous.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "identity_anonymous_upgrade_collisions", migrations.TransactionModeDefault, strings.ReplaceAll(upgradeCollisionSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize()), "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

// These are the two table-level check names assigned by the unchanged
// UpgradeMigrationSource history. Keep its array-shape/null checks and all
// identity, command and source uniqueness constraints intact.
const upgradeCollisionSQL = `ALTER TABLE @schema@.upgrades
 DROP CONSTRAINT upgrades_check3,
 DROP CONSTRAINT upgrades_check4,
 ADD CONSTRAINT upgrades_collision_count_v1 CHECK(cardinality(merge_fields)<=4 AND cardinality(merge_fields)=cardinality(merge_dispositions)),
 ADD CONSTRAINT upgrades_collision_scope_v1 CHECK(merge_fields<@ARRAY['identifier.email','identifier.phone','identifier.username','profile.display_name']::text[] AND 2=ALL(merge_dispositions)),
 ADD CONSTRAINT upgrades_collision_order_v1 CHECK(
  (cardinality(merge_fields)<2 OR merge_fields[1] COLLATE "C" < merge_fields[2] COLLATE "C") AND
  (cardinality(merge_fields)<3 OR merge_fields[2] COLLATE "C" < merge_fields[3] COLLATE "C") AND
  (cardinality(merge_fields)<4 OR merge_fields[3] COLLATE "C" < merge_fields[4] COLLATE "C")
 );`
