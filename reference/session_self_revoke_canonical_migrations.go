package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func (s StoreSet) canonicalSessionLifecycleMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || !f.session.canonicalLifecycleHistory {
		return catalog, nil
	}
	return canonicalLifecycleOutboxMigrationCatalog(ctx, catalog, "reference_session_canonical_lifecycle")
}

// canonicalOwnerLifecycleMigrationCatalog selects the same canonical history
// for native lifecycle owners composed outside the graph.
func (s StoreSet) canonicalOwnerLifecycleMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || !s.state.features.canonicalLifecycleOutboxHistory {
		return catalog, nil
	}
	return canonicalLifecycleOutboxMigrationCatalog(ctx, catalog, "reference_canonical_lifecycle_outbox")
}

// Every selected publication profile shares this existing upstream source and
// ledger. A second selection must not duplicate guards or rewrite the prefix.
// The concurrent-index step remains owned by the native migration runner.
func canonicalLifecycleOutboxMigrationCatalog(ctx context.Context, catalog []migrationHistory, field string) ([]migrationHistory, error) {
	canonical, err := (identityoutbox.CanonicalLifecycleMigrationSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	result := slices.Clone(catalog)
	found := 0
	for i, old := range result {
		if old.namespace != "identity_outbox" {
			continue
		}
		found++
		if len(old.history) > len(canonical) || !slices.Equal(old.history, canonical[:len(old.history)]) {
			return nil, identity.InvalidInputError{Field: field}
		}
		owners := make(map[migrations.Version]ModuleID, len(canonical))
		for _, step := range canonical {
			owners[step.Version()] = "outbox/postgres/identity"
		}
		if len(old.history) < len(canonical) {
			old.guards = append(slices.Clone(old.guards),
				migrationGuard{version: 2, schema: "public", columns: []string{"identity_outbox_bindings.canonical_event_id"}, constraints: []string{"identity_outbox_bindings.identity_outbox_canonical_event_id_valid"}},
				migrationGuard{version: 3, schema: "public", tables: []string{"identity_outbox_canonical_event_id"}})
		}
		old.history, old.owners = canonical, owners
		old.nativeOnly, old.nativeAfterReference = true, true
		result[i] = old
	}
	if found != 1 {
		return nil, identity.InvalidInputError{Field: field}
	}
	return result, nil
}
