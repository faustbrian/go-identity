package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// CanonicalSessionCacheMigrationNamespace retains the optional native expansion
// of the original session_revocations row, not another event or receipt store.
const CanonicalSessionCacheMigrationNamespace = "identity_session_canonical_cache_checkpoint"

// CanonicalSessionCacheMigrationSource returns the native expansion and separate
// validation for explicitly retained CanonicalCacheHistory. Install after the
// Reference predecessor with the upstream native runner and the namespace above.
// Each step keeps its own transaction. Loading performs no I/O or activation.
func (s StoreSet) CanonicalSessionCacheMigrationSource() migrations.Source {
	if s.state == nil || s.state.features == nil || s.state.features.session == nil {
		return canonicalSessionCacheMigrationSource{}
	}
	owner := s.state.features.session
	return canonicalSessionCacheMigrationSource{selected: owner.canonicalCacheHistory, schema: owner.canonicalCacheRepository.Schema}
}

type canonicalSessionCacheMigrationSource struct {
	selected bool
	schema   string
}

func (s canonicalSessionCacheMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if !s.selected {
		return nil, identity.InvalidInputError{Field: "reference_session_canonical_cache_migrations"}
	}
	return (sessionpg.CanonicalSessionCacheMigrationSource{Schema: s.schema, Version: 1, ValidationVersion: 2}).Load(ctx)
}

func (s StoreSet) canonicalSessionCacheMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || !f.session.canonicalCacheHistory {
		return catalog, nil
	}
	steps, err := s.CanonicalSessionCacheMigrationSource().Load(ctx)
	if err != nil {
		return nil, err
	}
	schema := f.session.canonicalCacheRepository.Schema
	return append(catalog, migrationHistory{
		namespace: CanonicalSessionCacheMigrationNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: schema,
			columns:     []string{"session_revocations.canonical_event_id", "session_revocations.canonical_event_digest", "session_revocations.cache_projection_digest", "session_revocations.cache_confirmed_at"},
			constraints: []string{"session_revocations.canonical_session_cache_shape"}, functions: []string{"keep_canonical_session_cache_checkpoint"}}},
		nativeOnly: true, nativeAfterReference: true,
	}), nil
}

func (s StoreSet) requireCanonicalSessionCacheMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/session/postgres", "identity/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 5 {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	var selected []migrationHistory
	for _, h := range catalog {
		if h.namespace == CanonicalSessionCacheMigrationNamespace || h.namespace == "identity_outbox" {
			selected = append(selected, h)
		}
	}
	if len(selected) != 2 {
		return identity.UnavailableError{}
	}
	present, err := readinessSchemaPresent(ctx, s.state, selected)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
