package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
)

// Reuse the released consumer ledgers, including their phased validation.
// Native SSO requires every predecessor guard but none of its runtime owners.
func (s StoreSet) ssoProviderDeletionOIDCCredentialMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features.ssoProviderDeletionOIDCCredential == nil {
		return catalog, nil
	}
	for _, source := range []func(context.Context) (migrationHistory, error){
		ssoProviderDeletionAuditConsumerHistory,
		ssoProviderDeletionOrganizationConsumerHistory,
		ssoProviderDeletionAuthorizationConsumerHistory,
		ssoProviderDeletionSCIMConsumerHistory,
		ssoProviderDeletionSCIMOrganizationConsumerHistory,
		ssoProviderDeletionSSOConsumerHistory,
	} {
		history, err := source(ctx)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == history.namespace }) {
			catalog = append(catalog, history)
		}
	}
	return catalog, nil
}

func (s StoreSet) requireSSOProviderDeletionOIDCCredentialMigrations(ctx context.Context) error {
	check, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"organization/postgres", "sso/postgres"}})
	if err != nil {
		return err
	}
	if len(check.Statuses) != 2 {
		return identity.UnavailableError{}
	}
	for _, status := range check.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	return s.requireSSOProviderDeletionOIDCCredentialStorage(ctx)
}

func (s StoreSet) requireSSOProviderDeletionOIDCCredentialStorage(ctx context.Context) error {
	history, err := ssoProviderDeletionSSOConsumerHistory(ctx)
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
