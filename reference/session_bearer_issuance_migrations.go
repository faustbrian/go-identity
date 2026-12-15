package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func (s StoreSet) sessionBearerIssuanceMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || f.session.bearerIssuanceHistorySchema == "" {
		return catalog, nil
	}
	catalog, err := counterPreparationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	schema := f.session.bearerIssuanceHistorySchema
	history, err := sessionBearerIssuanceMigrationHistory(ctx, schema)
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}

func sessionBearerIssuanceMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	history, err := (sessionpg.BearerAliasMigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	return migrationHistory{namespace: "identity_session_bearer_issuance", history: history,
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"bearer_aliases", "bearer_alias_payloads"}}}}, nil
}

func (s StoreSet) requireSessionBearerIssuanceMigrations(ctx context.Context) error {
	modules := []ModuleID{"identity/session/postgres", "identity/postgres", "identity/risk/postgres", "capability/postgres/identity", "audit/postgres", "rate-limit/postgres"}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != len(modules) {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	history, err := sessionBearerIssuanceMigrationHistory(ctx, s.state.features.session.bearerIssuanceHistorySchema)
	if err != nil {
		return err
	}
	present, err := readinessSchemaPresent(ctx, s.state, []migrationHistory{history})
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
