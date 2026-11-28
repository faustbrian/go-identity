package impersonationpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestGrantInventorySearchMigrationOwnsIndependentConcurrentIndexes(t *testing.T) {
	var source migrations.Source = GrantInventorySearchMigrationSource{}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 {
		t.Fatal("search history must contain two independent index steps", err)
	}
	for i, want := range []struct {
		name string
		sql  string
	}{
		{"grant_inventory_by_actor", `CREATE INDEX CONCURRENTLY grant_inventory_by_actor ON identity_impersonation.grants(tenant_id,requester_id,grant_id);`},
		{"grant_inventory_by_target", `CREATE INDEX CONCURRENTLY grant_inventory_by_target ON identity_impersonation.grants(tenant_id,target_id,grant_id);`},
	} {
		step := history[i]
		if step.Version() != migrations.Version(i+1) || step.Name() != want.name || step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" || step.UpSQL() != want.sql {
			t.Fatal("search index changed its stable allocation, exact column order, concurrent mode, or forward-only contract", i)
		}
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 2 || history[0] != again[0] || history[1] != again[1] {
		t.Fatal("search migration history is unstable", err)
	}
	history[0], history[1] = migrations.Migration{}, migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || len(reloaded) != 2 || reloaded[0] != again[0] || reloaded[1] != again[1] {
		t.Fatal("search source aliases caller-owned history", err)
	}
}

func TestGrantInventorySearchMigrationOfflineIsExplicitDistinctHistory(t *testing.T) {
	source := GrantInventorySearchMigrationSource{}
	online, err := source.Load(t.Context())
	if err != nil || len(online) != 2 {
		t.Fatal("load online history", err)
	}
	offline, err := source.LoadOffline(t.Context())
	if err != nil || len(offline) != 2 {
		t.Fatal("load explicitly selected offline history", err)
	}
	for i, sql := range []string{
		"SET LOCAL lock_timeout = '5s';\nCREATE INDEX grant_inventory_by_actor ON identity_impersonation.grants(tenant_id,requester_id,grant_id);",
		"SET LOCAL lock_timeout = '5s';\nCREATE INDEX grant_inventory_by_target ON identity_impersonation.grants(tenant_id,target_id,grant_id);",
	} {
		want, err := migrations.NewMigration(online[i].Version(), online[i].Name(), migrations.TransactionModeDefault, sql, "")
		if err != nil || offline[i] != want || offline[i].Checksum() == online[i].Checksum() {
			t.Fatal("offline selection lost bounded transactional locking or its distinct checksum", i, err)
		}
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 2 || again[0] != online[0] || again[1] != online[1] {
		t.Fatal("offline selection changed subsequent online history", err)
	}
}

func TestGrantInventorySearchMigrationRejectsNilAndPreservesCancellation(t *testing.T) {
	source := GrantInventorySearchMigrationSource{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, load := range []func(context.Context) ([]migrations.Migration, error){source.Load, source.LoadOffline} {
		var invalid identity.InvalidInputError
		if history, err := load(nil); !errors.As(err, &invalid) || invalid.Field != "impersonation_grant_inventory_search_migration" || history != nil {
			t.Fatal("nil context produced history or lost its classified error", err)
		}
		if history, err := load(ctx); !errors.Is(err, context.Canceled) || history != nil {
			t.Fatal("cancelled context produced history or lost cancellation", err)
		}
	}
}
