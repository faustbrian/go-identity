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

// A velocity graph is ready without the prune history and reports it
// degraded. With only its watermark step, a prune that must retire an aged
// unresolved attempt fails and stalls the anonymization wait, so readiness
// denies until the retirement audit step is applied too.
func proveReferenceVelocityRetirementAuditReadiness(t *testing.T, ctx context.Context, server *reference.Server, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	const missing = reference.DegradationCode("velocity_prune_watermark_missing")
	if ready := server.Readiness(ctx); !ready.Ready || !slices.Contains(ready.Degraded, missing) {
		t.Fatal("a missing velocity prune history was not reported degraded", ready.Failures, ready.Degraded)
	}
	source, err := stores.VelocityPruneMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.VelocityPruneMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	up := func(source migrations.Source) {
		t.Helper()
		runner, err := migrations.NewRunner(source, namespace)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply the native velocity prune history", err)
		}
	}
	up(firstMigrationStep{source})
	if ready := server.Readiness(ctx); ready.Ready || !slices.Contains(ready.Failures, "schema_incompatible") {
		t.Fatal("readiness accepted a prune history without its retirement audit", ready.Failures, ready.Degraded)
	}
	up(source)
	if ready := server.Readiness(ctx); !ready.Ready || slices.Contains(ready.Degraded, missing) {
		t.Fatal("the complete velocity prune history was not ready", ready.Failures, ready.Degraded)
	}
}

// firstMigrationStep loads only the first step of a history, as a deployment
// that applied an older release of it did.
type firstMigrationStep struct{ migrations.Source }

func (s firstMigrationStep) Load(ctx context.Context) ([]migrations.Migration, error) {
	steps, err := s.Source.Load(ctx)
	if err != nil {
		return nil, err
	}
	return steps[:1], nil
}
