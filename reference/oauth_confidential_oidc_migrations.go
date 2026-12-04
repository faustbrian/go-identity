package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

const oauthConfidentialOIDCMigrationVersion = 6

func oauthConfidentialOIDCMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	base := oauthpg.MigrationSource{Schema: schema, Version: 1}
	consent := oauthpg.ConsentMigrationSource{Base: base, Schema: schema, Version: 2}
	clients := oauthpg.ClientMigrationSource{Base: consent, Schema: schema, Version: 3}
	rotation := oauthpg.ClientRotationMigrationSource{Base: clients, Schema: schema, Version: 4}
	signing := oauthpg.SigningMigrationSource{Base: rotation, Schema: schema, Version: 5}
	steps, err := (oauthpg.UserInfoBearerMigrationSource{Base: signing, Schema: schema, Version: oauthConfidentialOIDCMigrationVersion}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	owner := map[migrations.Version]ModuleID{}
	for _, step := range steps {
		owner[step.Version()] = "oauth-server/postgres"
	}
	return migrationHistory{namespace: "identity_oauth_confidential_oidc", history: steps, owners: owner, guards: []migrationGuard{
		{version: 1, schema: schema},
		{version: 1, schema: schema, tables: []string{"grants", "artifacts", "consents", "effects"}},
		{version: 2, schema: schema, columns: []string{"consents.generation", "grants.consent_generation", "effects.consent_id"}, constraints: []string{"consents.consent_owned_reference", "grants.grant_owned_consent", "effects.effect_exact_owner"}},
		{version: 3, schema: schema, tables: []string{"managed_clients"}, columns: []string{"effects.client_id"}},
		{version: 4, schema: schema, columns: []string{"managed_clients.secret_version", "managed_clients.previous_secret_digest"}, constraints: []string{"managed_clients.managed_client_rotation"}},
		{version: 5, schema: schema, tables: []string{"signing_keys", "signing_selection"}},
		{version: oauthConfidentialOIDCMigrationVersion, schema: schema, tables: []string{"userinfo_bearer_locators"}},
	}}, nil
}

func (s StoreSet) oauthConfidentialOIDCMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.oauthConfidentialOIDC == nil {
		return catalog, nil
	}
	catalog, err := oauthCounterMigrationCatalog(ctx, catalog, s.state.config.Schema)
	if err != nil {
		return nil, err
	}
	history, err := oauthConfidentialOIDCMigrationHistory(ctx, f.oauthConfidentialOIDC.schema)
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}

func (s StoreSet) requireOAuthConfidentialOIDCMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"oauth-server/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].CurrentVersion != oauthConfidentialOIDCMigrationVersion ||
		checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	history, err := oauthConfidentialOIDCMigrationHistory(ctx, s.state.features.oauthConfidentialOIDC.schema)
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
