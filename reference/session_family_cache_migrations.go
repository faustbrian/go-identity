package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// CanonicalSessionFamilyCacheMigrationNamespace retains the optional original
// family_revocations metadata, never another outbox, inbox or receipt owner.
const CanonicalSessionFamilyCacheMigrationNamespace = "identity_session_family_cache_checkpoint"

// CanonicalSessionFamilyCacheMigrationSource returns the native expansion and
// separate validation only for retained CanonicalFamilyCacheHistory. Install
// after the Reference predecessor through the upstream native runner in this
// namespace. Loading performs no I/O, guard selection or cache activation.
func (s StoreSet) CanonicalSessionFamilyCacheMigrationSource() migrations.Source {
	if s.state == nil || s.state.features == nil || s.state.features.session == nil || s.state.features.session.familyCache == nil {
		return sessionFamilyCacheMigrationSource{}
	}
	owner := s.state.features.session.familyCache
	return sessionFamilyCacheMigrationSource{selected: owner.history, schema: owner.repository.Schema}
}

type sessionFamilyCacheMigrationSource struct {
	selected bool
	schema   string
}

func (s sessionFamilyCacheMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if !s.selected {
		return nil, identity.InvalidInputError{Field: "reference_session_family_cache_migrations"}
	}
	return (sessionpg.CanonicalFamilyCacheMigrationSource{Schema: s.schema, Version: 1, ValidationVersion: 2}).Load(ctx)
}

func (s StoreSet) sessionFamilyCacheMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.session == nil || s.state.features.session.familyCache == nil || !s.state.features.session.familyCache.history {
		return catalog, nil
	}
	steps, err := s.CanonicalSessionFamilyCacheMigrationSource().Load(ctx)
	if err != nil {
		return nil, err
	}
	schema := s.state.features.session.familyCache.repository.Schema
	return append(catalog, migrationHistory{namespace: CanonicalSessionFamilyCacheMigrationNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: schema,
			columns:     []string{"family_revocations.canonical_event_id", "family_revocations.canonical_event_digest", "family_revocations.cache_projection_digest", "family_revocations.cache_confirmed_at"},
			constraints: []string{"family_revocations.canonical_family_cache_shape"}, functions: []string{"keep_canonical_family_cache_checkpoint"}}},
		nativeOnly: true, nativeAfterReference: true,
	}), nil
}

func (s StoreSet) requireSessionFamilyCacheMigrations(ctx context.Context) error {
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
		if h.namespace == CanonicalSessionFamilyCacheMigrationNamespace || h.namespace == "identity_outbox" {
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
