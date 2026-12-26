package main

import (
	"context"

	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// migrateBaselineDurableRetention applies the durable counter prune indexes
// with the native runner after the Reference migrations. They are built
// concurrently, so they stay out of the transactional Reference plan; the
// durable-admission graph's retention worker needs them. A rerun finds an
// empty plan.
func migrateBaselineDurableRetention(ctx context.Context, pool *database.Pool, stores reference.StoreSet) error {
	source, err := stores.DurableCounterPruneIndexMigrationSource()
	if err != nil {
		return err
	}
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		return err
	}
	native, err := backend.ForNamespace(reference.DurableCounterPruneIndexMigrationNamespace)
	if err != nil {
		return err
	}
	runner, err := migrations.NewRunner(source, native)
	if err != nil {
		return err
	}
	if _, err := runner.Up(ctx); err != nil {
		return err
	}
	plan, err := runner.Plan(ctx)
	if err != nil {
		return err
	}
	if len(plan.Steps()) != 0 {
		return errLocalProfile
	}
	return nil
}
