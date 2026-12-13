package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const sessionRevokeSetHistory = "identity_session_revoke_set"

func (s StoreSet) sessionRevokeSetMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || f.session.revokeSetHistorySchema == "" {
		return catalog, nil
	}
	schema := f.session.revokeSetHistorySchema
	steps, err := (sessionpg.RevokeSetMigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: sessionRevokeSetHistory, history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"set_revocations", "session_owner_active_order"}}},
	}), nil
}

func (s StoreSet) requireSessionRevokeSetMigration(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/session/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	selected, err := s.sessionRevokeSetMigrationCatalog(ctx, nil)
	if err != nil {
		return err
	}
	if len(selected) != 1 {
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
