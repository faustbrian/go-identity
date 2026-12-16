package reference

import (
	"context"
	"slices"

	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const ssoProviderDeletionAdmissionHistory = "identity_sso_provider_deletion_admission"

func (s StoreSet) ssoProviderDeletionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if f := s.state.features; f == nil || f.ssoProviderDeletion == nil {
		return catalog, nil
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_organization_domains" }) {
		domains, err := organizationDomainsMigrationHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, domains)
	}
	// The native deletion owner reads the stored provider protocol even for
	// an existing OIDC provider. Select its existing registry prefix, not
	// enterprise OAuth2 sign-in or a second schema.
	catalog, err := appendSSORegistrationOAuthProtocolHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	// The provider-source history owns the already released phased expansion,
	// validation, and role projector. Only the admission tables are new
	// here. Preserve the existing ledgers and do not select cascade workers.
	history := migrationHistory{namespace: ssoProviderDeletionAdmissionHistory, owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "sso/postgres", ssopg.ProviderDeletionAdmissionMigrationSource{Version: 1}, migrationGuard{
		version: 1, schema: "sso_providers", tables: []string{"provider_deletion_cascades", "provider_deletion_consumers"},
	}); err != nil {
		return nil, err
	}
	catalog = append(catalog, history)
	f := s.state.features
	if f.ssoProviderDeletionAudit == nil && f.ssoProviderDeletionOrganization == nil && f.ssoProviderDeletionSession == nil && f.ssoProviderDeletionAuthorization == nil && f.ssoProviderDeletionSCIM == nil && f.ssoProviderDeletionSCIMOrganization == nil && !f.ssoDeletionAuthorizationCacheHistory {
		return catalog, nil
	}
	// The organization acknowledgement guard requires the audit schema
	// predecessor, but not audit runtime policy, credentials or application.
	consumers, err := ssoProviderDeletionAuditConsumerHistory(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, consumers)
	if f.ssoProviderDeletionOrganization != nil {
		core, index, err := ssoProviderDeletionOrganizationHistories(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, core, index)
	}
	// Later native consumer guards retain each validated predecessor, but
	// schema selection must never select the predecessor's runtime owner.
	if f.ssoProviderDeletionOrganization != nil || f.ssoProviderDeletionAuthorization != nil || f.ssoProviderDeletionSCIM != nil || f.ssoProviderDeletionSCIMOrganization != nil || f.ssoDeletionAuthorizationCacheHistory {
		organization, err := ssoProviderDeletionOrganizationConsumerHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, organization)
	}
	if f.ssoProviderDeletionAuthorization != nil || f.ssoProviderDeletionSCIM != nil || f.ssoProviderDeletionSCIMOrganization != nil || f.ssoDeletionAuthorizationCacheHistory {
		authorization, err := ssoProviderDeletionAuthorizationConsumerHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, authorization)
	}
	return catalog, nil
}
