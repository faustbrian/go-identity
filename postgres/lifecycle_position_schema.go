package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// LifecyclePositionMigrationSource adds the empty, native user-lifecycle
// position projection after the existing kernel migration history. Base must
// install identity.directory_id and identity.version. No historical positions
// are fabricated and no existing table is scanned or modified. Installing
// the schema does not activate tracking or authorize privacy export.
type LifecyclePositionMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = LifecyclePositionMigrationSource{}

// Load appends one forward-only migration to a copy of Base's history. Apply
// the schema before selecting any writer that uses it. No down SQL exists:
// discarding a position could make an older snapshot look current.
func (s LifecyclePositionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "lifecycle_position_migration"}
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
	next, err := migrations.NewMigration(s.Version, "identity_lifecycle_positions", migrations.TransactionModeDefault, lifecyclePositionSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), next), nil
}

const lifecyclePositionSchemaSQL = `CREATE TABLE identity.lifecycle_positions (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 position identity.version NOT NULL,
 PRIMARY KEY(tenant_id,user_id)
);
`
