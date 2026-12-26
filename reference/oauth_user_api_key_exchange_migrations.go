package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

// OAuthUserAPIKeyExchangeMigrationNamespace is the stable ledger namespace
// for the optional native USER API-key exchange history. Use the existing
// PostgreSQL migration backend's ForNamespace with this exact value.
const OAuthUserAPIKeyExchangeMigrationNamespace = "identity_oauth_user_api_key" // #nosec G101 -- a migration or index namespace name, not a credential.

const oauthUserAPIKeyMigrationOwner ModuleID = "oauth-server/postgres" // #nosec G101 -- a module owner name, not a credential.
const oauthUserAPIKeyMigrationVersion = 8

// OAuthUserAPIKeyExchangeMigrationSource exposes the existing OAuth owner
// history selected by this Reference graph. Install it with an explicitly
// authorized native migrations Runner, not ReferenceMigrationApply: its
// concurrent index must run outside a transaction. The source does not install
// schema, create client authority, or become an HTTP operation.
func (s StoreSet) OAuthUserAPIKeyExchangeMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.closed || s.state.features == nil || s.state.features.oauthUserAPIKeyHistorySchema == "" {
		return nil, identity.UnavailableError{}
	}
	return oauthUserAPIKeyExchangeSource(s.state.features.oauthUserAPIKeyHistorySchema), nil
}

func oauthUserAPIKeyExchangeSource(schema string) migrations.Source {
	return oauthpg.APIKeyExchangeMigrationSource{Base: oauthpg.MigrationSource{Schema: schema, Version: 1}, Schema: schema, Version: 2}
}

func oauthUserAPIKeyExchangeMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	steps, err := oauthUserAPIKeyExchangeSource(schema).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	owners := make(map[migrations.Version]ModuleID, len(steps))
	for _, step := range steps {
		owners[step.Version()] = oauthUserAPIKeyMigrationOwner
	}
	return migrationHistory{
		namespace: OAuthUserAPIKeyExchangeMigrationNamespace, history: steps, owners: owners, nativeOnly: true,
		guards: []migrationGuard{
			{version: 1, schema: schema},
			{version: 1, schema: schema, tables: []string{"grants", "artifacts", "consents", "effects"}},
			{version: 2, schema: schema, columns: []string{"grants.api_key_source", "grants.api_key_only"}, constraints: []string{"grants.grants_api_key_pair", "grants.grants_api_key_source"}},
			{version: 3, schema: schema, columns: []string{"artifacts.api_key_only", "artifacts.api_key_root"}, constraints: []string{"artifacts.artifacts_api_key_parent", "artifacts.artifacts_api_key_shape", "artifacts.artifacts_api_key_metadata"}},
			// PostgreSQL renames the concurrent index when attaching the unique
			// constraint. Only the durable successor name remains after step 5.
			{version: 5, schema: schema, constraints: []string{"grants.grants_api_key_reference"}},
			{version: 6, schema: schema, constraints: []string{"artifacts.artifacts_api_key_reference"}},
		},
	}, nil
}

func (s StoreSet) oauthUserAPIKeyExchangeMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.oauthUserAPIKeyHistorySchema == "" {
		return catalog, nil
	}
	history, err := oauthUserAPIKeyExchangeMigrationHistory(ctx, s.state.features.oauthUserAPIKeyHistorySchema)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, history)
	if n := s.state.features.oauthUserAPIKey; n != nil && n.accessSigning != nil {
		signing, err := oauthAccessSigningHistoryIn(ctx, oauthUserAPIKeyAccessSigningNamespace, n.schema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, signing)
	}
	return catalog, nil
}

// oauthUserAPIKeyAccessSigningNamespace holds the JWT access signing step of
// the USER API-key exchange issuer, apart from the native exchange ledger.
const oauthUserAPIKeyAccessSigningNamespace = "identity_oauth_user_api_key_access_signing" // #nosec G101 -- a migration namespace name, not a credential.

func (s StoreSet) requireOAuthUserAPIKeyExchangeMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{oauthUserAPIKeyMigrationOwner}})
	if err != nil {
		return err
	}
	// The owner's current version is its highest step across namespaces: the
	// JWT access signing step sits above the exchange history when selected.
	want := uint64(oauthUserAPIKeyMigrationVersion)
	n := s.state.features.oauthUserAPIKey
	if n != nil && n.accessSigning != nil {
		want = oauthAccessSigningVersion
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].CurrentVersion != want ||
		checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	history, err := oauthUserAPIKeyExchangeMigrationHistory(ctx, s.state.features.oauthUserAPIKeyHistorySchema)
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
	if n != nil && n.accessSigning != nil {
		if err := s.requireOAuthAccessSigningMigration(ctx, n.schema); err != nil {
			return err
		}
	}
	return ctx.Err()
}
