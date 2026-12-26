//go:build integration

package reference_test

import (
	"context"
	"slices"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// A durable graph stays ready without the concurrent prune indexes but reports
// them as degraded, and the report clears once the native index history runs.
func proveReferenceDurablePruneIndexDegradation(t *testing.T, ctx context.Context, server *reference.Server, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	const missing = reference.DegradationCode("durable_counter_prune_index_missing")
	if ready := server.Readiness(ctx); !ready.Ready || !slices.Contains(ready.Degraded, missing) {
		t.Fatal("missing durable prune indexes were not reported degraded", ready.Failures, ready.Degraded)
	}
	source, err := stores.DurableCounterPruneIndexMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.DurableCounterPruneIndexMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the native durable prune indexes", err)
	}
	if ready := server.Readiness(ctx); !ready.Ready || slices.Contains(ready.Degraded, missing) {
		t.Fatal("installed durable prune indexes still reported degraded", ready.Failures, ready.Degraded)
	}
}
