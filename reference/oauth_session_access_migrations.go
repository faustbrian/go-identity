package reference

import (
	"context"
	"slices"

	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

const oauthSessionAccessMigrationVersion = 4
const oauthSessionAccessMembershipMigrationVersion = 5

func oauthSessionAccessMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	base := oauthpg.MigrationSource{Schema: schema, Version: 1}
	consent := oauthpg.ConsentMigrationSource{Base: base, Schema: schema, Version: 2}
	signing := oauthpg.SigningMigrationSource{Base: consent, Schema: schema, Version: 3}
	history, err := (oauthpg.SessionAccessMigrationSource{Base: signing, Schema: schema, Version: oauthSessionAccessMigrationVersion}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	owners := make(map[migrations.Version]ModuleID, len(history))
	for _, migration := range history {
		owners[migration.Version()] = "oauth-server/postgres"
	}
	return migrationHistory{namespace: "identity_oauth_session_access", history: history, owners: owners, guards: []migrationGuard{
		{version: 1, schema: schema},
		{version: 1, schema: schema, tables: []string{"grants", "artifacts", "consents", "effects"}},
		{version: 2, schema: schema, columns: []string{"consents.generation", "grants.consent_generation", "effects.consent_id"}, constraints: []string{"grants.grant_owned_consent", "effects.effect_exact_owner"}},
		{version: 3, schema: schema, tables: []string{"signing_keys", "signing_selection"}},
		{version: oauthSessionAccessMigrationVersion, schema: schema, tables: []string{"session_access_issuances"}, columns: []string{"session_access_issuances.digest", "session_access_issuances.kid"}},
	}}, nil
}

func oauthSessionAccessMembershipMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	history, err := oauthSessionAccessMigrationHistory(ctx, schema)
	if err != nil {
		return migrationHistory{}, err
	}
	steps, err := (oauthpg.SessionAccessMembershipMigrationSource{Base: fixedMigrationSource(history.history), Schema: schema, Version: oauthSessionAccessMembershipMigrationVersion}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	history.history = steps
	history.owners[oauthSessionAccessMembershipMigrationVersion] = "oauth-server/postgres"
	history.guards = append(history.guards, migrationGuard{version: oauthSessionAccessMembershipMigrationVersion, schema: schema,
		tables: []string{"session_access_memberships"}, columns: []string{"session_access_memberships.organization_id", "session_access_memberships.member_version", "session_access_memberships.authorization_version"}})
	return history, nil
}

func (s StoreSet) selectedOAuthSessionAccessMigrationHistory(ctx context.Context) (migrationHistory, error) {
	selected := s.state.features.oauthSessionAccess
	if selected.membershipVerify != nil {
		return oauthSessionAccessMembershipMigrationHistory(ctx, selected.schema)
	}
	return oauthSessionAccessMigrationHistory(ctx, selected.schema)
}

func (s StoreSet) oauthSessionAccessMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.oauthSessionAccess == nil {
		return catalog, nil
	}
	catalog, err := oauthCounterMigrationCatalog(ctx, catalog, s.state.config.Schema)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_capability" }) {
		source, err := migrations.NewFSSource(ownedMigrationFiles{issuerpg.Migrations()}, ".")
		if err != nil {
			return nil, err
		}
		capability := migrationHistory{namespace: "identity_capability", owners: map[migrations.Version]ModuleID{}}
		guard := migrationGuard{version: 1, schema: "public", tables: []string{"capability_identity_one_use"}}
		if err := appendEnterpriseMigration(ctx, &capability, "capability/postgres/identity", source, guard); err != nil {
			return nil, err
		}
		catalog = append(catalog, capability)
	}
	if s.state.features.oauthSessionAccess.membershipVerify != nil {
		catalog, err = organizationCredentialAuthorityMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	history, err := s.selectedOAuthSessionAccessMigrationHistory(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}

func (s StoreSet) requireOAuthSessionAccessMigrations(ctx context.Context) error {
	modules := []ModuleID{"oauth-server/postgres", "capability/postgres/identity"}
	expectedVersion := oauthSessionAccessMigrationVersion
	if s.state.features.oauthSessionAccess.membershipVerify != nil {
		modules = append(modules, "organization/postgres", "identity/session/postgres")
		expectedVersion = oauthSessionAccessMembershipMigrationVersion
	}
	if s.state.features.oauthSessionAccess.rate != nil {
		modules = append(modules, "rate-limit/postgres")
	}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != len(modules) {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible || status.Module == "oauth-server/postgres" && status.CurrentVersion != uint64(expectedVersion) {
			return identity.UnavailableError{}
		}
	}
	history, err := s.selectedOAuthSessionAccessMigrationHistory(ctx)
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
