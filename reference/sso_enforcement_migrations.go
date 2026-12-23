package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func ssoRecoverySessionMigrationHistory(ctx context.Context, sessionSchema string) (migrationHistory, error) {
	recovery := migrationHistory{namespace: "identity_sso_recovery_session", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &recovery, "identity/session/postgres", sessionpg.SSORecoverySessionMigrationSource{Schema: sessionSchema, Version: 1}, migrationGuard{
		version: 1, schema: sessionSchema, tables: []string{"sso_recovery_sessions"},
	}); err != nil {
		return migrationHistory{}, err
	}
	if err := appendEnterpriseMigration(ctx, &recovery, "identity/session/postgres", sessionpg.SSORecoverySessionUseMigrationSource{Schema: sessionSchema, Version: 2}, migrationGuard{
		version: 2, schema: sessionSchema, columns: []string{"sso_recovery_sessions.used_at", "sso_recovery_sessions.use_command_id"},
		constraints: []string{"sso_recovery_sessions.sso_recovery_sessions_use_pair"},
	}); err != nil {
		return migrationHistory{}, err
	}
	return recovery, nil
}

func requiredSSOMigrationCatalog(ctx context.Context, catalog []migrationHistory, sessionSchema string) ([]migrationHistory, error) {
	enforcement := migrationHistory{namespace: "identity_sso_enforcement", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &enforcement, "sso/postgres", ssopg.ProviderEnforcementMigrationSource{Version: 1}, migrationGuard{
		version: 1, schema: "sso_providers", tables: []string{"enforcement_policies"},
	}); err != nil {
		return nil, err
	}
	if err := appendEnterpriseMigration(ctx, &enforcement, "sso/postgres", ssopg.RequiredEnforcementMigrationSource{Version: 2}, migrationGuard{
		version: 2, schema: "sso_providers", columns: []string{
			"enforcement_policies.recovery_user_id", "enforcement_policies.recovery_totp_id",
			"enforcement_policies.recovery_totp_version", "enforcement_policies.recovery_factor_authority_version",
		}, constraints: []string{"enforcement_policies.enforcement_policies_mode_recovery_check"},
	}); err != nil {
		return nil, err
	}
	if err := appendEnterpriseMigration(ctx, &enforcement, "sso/postgres", ssopg.EnforcementPolicyDomainsMigrationSource{Version: 3}, migrationGuard{
		version: 3, schema: "sso_providers", tables: []string{"enforcement_policy_domains"},
		constraints: []string{"enforcement_policy_domains.enforcement_policy_domains_pkey",
			"enforcement_policy_domains.enforcement_policy_domains_tenant_id_organization_id_fkey"},
	}); err != nil {
		return nil, err
	}
	recovery, err := ssoRecoverySessionMigrationHistory(ctx, sessionSchema)
	if err != nil {
		return nil, err
	}

	// Reuse the native shared ledgers, including longer selected prefixes.
	// The recovery profile must not create a second organization or provider registry.
	selections := []struct {
		namespace string
		load      func(context.Context) (migrationHistory, error)
	}{
		{"identity_organization", organizationBaseMigrationHistory},
		{"identity_organization_credential_authority", func(ctx context.Context) (migrationHistory, error) {
			authority, err := organizationCredentialAuthorityMigrationCatalog(ctx, nil)
			if err != nil {
				return migrationHistory{}, err
			}
			return authority[0], nil
		}},
		{"identity_organization_domains", organizationDomainsMigrationHistory},
		{"identity_enterprise_oidc", func(ctx context.Context) (migrationHistory, error) {
			return enterpriseProviderMigrationHistory(ctx, false, false)
		}},
		{enforcement.namespace, func(context.Context) (migrationHistory, error) { return enforcement, nil }},
		{recovery.namespace, func(context.Context) (migrationHistory, error) { return recovery, nil }},
	}
	ranks := make(map[string]int, len(selections))
	for rank, selection := range selections {
		ranks[selection.namespace] = rank
	}
	previousRank := -1
	for _, history := range catalog {
		rank, selected := ranks[history.namespace]
		if !selected {
			continue
		}
		if rank <= previousRank {
			return nil, identity.InvalidInputError{Field: "reference_catalog"}
		}
		previousRank = rank
	}
	// Insertion can add a missing predecessor ahead of an installed dependent,
	// but must not mutate the caller's slice or any installed history.
	catalog = slices.Clone(catalog)
	for rank, selection := range selections {
		if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == selection.namespace }) {
			continue
		}
		history, err := selection.load(ctx)
		if err != nil {
			return nil, err
		}
		position := slices.IndexFunc(catalog, func(h migrationHistory) bool {
			otherRank, selected := ranks[h.namespace]
			return selected && otherRank > rank
		})
		if position < 0 {
			position = len(catalog)
		}
		catalog = slices.Insert(catalog, position, history)
	}
	return catalog, nil
}
