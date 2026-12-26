package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

const oauthOrganizationAPIKeyMigrationVersion = 12

// OAuthOrganizationAPIKeyExchangeMigrationSource returns the selected native
// history, including its unchanged USER prefix. Apply it in the existing
// OAuthUserAPIKeyExchangeMigrationNamespace with the native migrations runner:
// the prefix contains a concurrent index and cannot use Reference apply.
func (s StoreSet) OAuthOrganizationAPIKeyExchangeMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.closed || s.state.features == nil || s.state.features.oauthOrganizationAPIKeyHistorySchema == "" {
		return nil, identity.UnavailableError{}
	}
	return oauthOrganizationAPIKeyExchangeSource(s.state.features.oauthOrganizationAPIKeyHistorySchema), nil
}

// Organization selection extends the installed USER history in its existing
// schema and ledger. Retain this complete source after disabling organization
// routes; selecting only its USER prefix would reject the installed suffix.
func oauthOrganizationAPIKeyExchangeSource(schema string) migrations.Source {
	return oauthpg.OrganizationAPIKeyExchangeMigrationSource{
		Base: oauthUserAPIKeyExchangeSource(schema), Schema: schema, Version: 9,
	}
}

func oauthOrganizationAPIKeyExchangeMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	history, err := oauthUserAPIKeyExchangeMigrationHistory(ctx, schema)
	if err != nil {
		return migrationHistory{}, err
	}
	steps, err := oauthOrganizationAPIKeyExchangeSource(schema).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	history.history = steps
	for _, step := range steps {
		history.owners[step.Version()] = oauthUserAPIKeyMigrationOwner
	}
	history.guards = oauthOrganizationAPIKeyExchangeMigrationGuards(schema, history.guards)
	return history, nil
}

func oauthOrganizationAPIKeyExchangeMigrationGuards(schema string, prefix []migrationGuard) []migrationGuard {
	guards := slices.Clone(prefix)
	for i := range guards {
		// Native organization step 11 replaces the USER-only source CHECK.
		// Its durable successor is owned by step 11, not the original step 2.
		guards[i].constraints = slices.DeleteFunc(slices.Clone(guards[i].constraints), func(name string) bool {
			return name == "grants.grants_api_key_source"
		})
	}
	return append(guards,
		migrationGuard{version: 9, schema: schema, constraints: []string{"grants.grants_api_key_organization_owner"}},
		migrationGuard{version: 11, schema: schema, constraints: []string{"grants.grants_api_key_organization_source"}},
	)
}

func (s StoreSet) oauthOrganizationAPIKeyExchangeMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.oauthOrganizationAPIKeyHistorySchema == "" {
		return catalog, nil
	}
	history, err := oauthOrganizationAPIKeyExchangeMigrationHistory(ctx, s.state.features.oauthOrganizationAPIKeyHistorySchema)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, history)
	if n := s.state.features.oauthOrganizationAPIKey; n != nil && n.accessSigning != nil {
		signing, err := oauthAccessSigningHistoryIn(ctx, oauthOrganizationAPIKeyAccessSigningNamespace, n.schema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, signing)
	}
	return catalog, nil
}

// oauthOrganizationAPIKeyAccessSigningNamespace holds the JWT access signing
// step of the ORGANIZATION API-key exchange issuer, apart from its ledger. It
// stays within the migration backend's namespace length limit.
const oauthOrganizationAPIKeyAccessSigningNamespace = "identity_oauth_org_api_key_access_signing" // #nosec G101 -- a migration namespace name, not a credential.

func (s StoreSet) requireOAuthOrganizationAPIKeyExchangeMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{oauthUserAPIKeyMigrationOwner}})
	if err != nil {
		return err
	}
	// The owner's current version is its highest step across namespaces: the
	// JWT access signing step sits above the exchange history when selected.
	want := uint64(oauthOrganizationAPIKeyMigrationVersion)
	n := s.state.features.oauthOrganizationAPIKey
	if n != nil && n.accessSigning != nil {
		want = oauthAccessSigningVersion
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].CurrentVersion != want ||
		checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	history, err := oauthOrganizationAPIKeyExchangeMigrationHistory(ctx, s.state.features.oauthOrganizationAPIKeyHistorySchema)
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
