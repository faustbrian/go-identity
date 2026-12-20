package reference

import (
	"context"
	"slices"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func (s StoreSet) ssoDomainVerificationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.ssoDomainVerification == nil {
		return catalog, nil
	}
	catalog, err := organizationCredentialAuthorityMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_organization_domains" }) {
		domains, err := organizationDomainsMigrationHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, domains)
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc" }) {
		providers, err := enterpriseProviderMigrationHistory(ctx, false, false)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, providers)
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_capability" }) {
		source, err := migrations.NewFSSource(ownedMigrationFiles{capabilitypg.Migrations()}, ".")
		if err != nil {
			return nil, err
		}
		capabilities := migrationHistory{namespace: "identity_capability", owners: map[migrations.Version]ModuleID{}}
		if err := appendEnterpriseMigration(ctx, &capabilities, "capability/postgres/identity", source, migrationGuard{version: 1, schema: "public", tables: []string{"capability_identity_one_use"}}); err != nil {
			return nil, err
		}
		catalog = append(catalog, capabilities)
	}
	history := migrationHistory{namespace: "identity_sso_domain_verification", owners: map[migrations.Version]ModuleID{}}
	for _, step := range []struct {
		source migrations.Source
		guard  migrationGuard
	}{
		{ssopg.DomainChallengeMigrationSource{Version: 1}, migrationGuard{version: 1, schema: "sso", tables: []string{"domain_challenges"}}},
		{ssopg.DomainChallengeGenerationMigrationSource{Version: 2}, migrationGuard{version: 2, schema: "sso", tables: []string{"domain_challenge_generation_history", "domain_challenge_generation_slots"}}},
		{ssopg.DomainChallengeProviderMigrationSource{Version: 3}, migrationGuard{version: 3, schema: "sso", columns: []string{"domain_challenge_generation_history.provider_id", "domain_challenge_generation_history.provider_version"}, functions: []string{"domain_challenge_provider_slot_retained"}, constraints: []string{"domain_challenge_generation_history.domain_challenge_provider_binding"}}},
	} {
		if err := appendEnterpriseMigration(ctx, &history, "sso/postgres", step.source, step.guard); err != nil {
			return nil, err
		}
	}
	return append(catalog, history), nil
}
