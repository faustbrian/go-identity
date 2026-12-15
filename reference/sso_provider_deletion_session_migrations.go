package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const ssoProviderDeletionSessionSourceHistory = "identity_sso_provider_deletion_session_sources"
const ssoProviderDeletionSessionOwnerHistory = "identity_sso_provider_deletion_session_owner"

// SSOProviderDeletionSessionIndexNamespace retains the native concurrent SP
// inventory index independently of the transactional Reference migration plan.
const SSOProviderDeletionSessionIndexNamespace = "identity_sso_provider_deletion_session_idx"

func (s StoreSet) ssoProviderDeletionSessionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	selected := s.state.features.ssoProviderDeletionSession
	if selected == nil {
		return catalog, nil
	}
	sources := migrationHistory{namespace: ssoProviderDeletionSessionSourceHistory, owners: map[migrations.Version]ModuleID{}}
	for _, step := range []struct {
		source migrations.Source
		guard  migrationGuard
	}{
		{ssopg.ProviderDeletionSessionSourceManifestMigrationSource{Version: 1}, migrationGuard{version: 1,
			schema: "sso_providers", tables: []string{"provider_deletion_session_source_manifests"},
			functions: []string{"keep_provider_deletion_session_source_manifest"}}},
		{ssopg.ProviderDeletionSessionSettlementMigrationSource{Version: 2}, migrationGuard{version: 2,
			schema: "sso_providers", tables: []string{"provider_deletion_session_progress", "provider_deletion_session_revocation_links"},
			functions: []string{"keep_provider_deletion_session_revocation_link", "keep_provider_deletion_session_sp_source"}}},
	} {
		if err := appendEnterpriseMigration(ctx, &sources, "sso/postgres", step.source, step.guard); err != nil {
			return nil, err
		}
	}
	// The native expansion retains the installed predecessor's full predicate
	// and name. Co-selected SAML/logout histories must remain valid siblings.
	predecessor := "session_revocations_purpose_check"
	for _, history := range catalog {
		if history.namespace == enterpriseOIDCLogoutSessionHistory {
			predecessor = enterpriseOIDCLogoutSessionConstraint
		}
		if history.namespace == "identity_enterprise_saml_logout_start_session" {
			predecessor = enterpriseSAMLLogoutStartConstraint
		}
	}
	schema := selected.owner.provider.Session.Schema
	sessions := migrationHistory{namespace: ssoProviderDeletionSessionOwnerHistory, owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &sessions, "identity/session/postgres",
		sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{Schema: schema, Version: 1, ValidationVersion: 2, PreviousConstraint: predecessor},
		migrationGuard{version: 1, schema: schema, constraints: []string{"session_revocations." + predecessor},
			constraintValue: "identity.sso.provider-deletion.session-revoke"}); err != nil {
		return nil, err
	}
	if err := appendEnterpriseMigration(ctx, &sessions, "identity/session/postgres",
		sessionpg.SSOProviderDeletionAcknowledgementMigrationSource{Schema: schema, Version: 3},
		migrationGuard{version: 3, schema: schema, tables: []string{"sso_provider_deletion_acknowledgements"},
			functions: []string{"keep_sso_provider_deletion_acknowledgement"}}); err != nil {
		return nil, err
	}
	index, err := ssoProviderDeletionSessionIndexHistory(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, sources, sessions, index), nil
}

func ssoProviderDeletionSessionIndexHistory(ctx context.Context) (migrationHistory, error) {
	steps, err := (ssopg.ProviderDeletionSessionInventoryMigrationSource{SPVersion: 1}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	return migrationHistory{namespace: SSOProviderDeletionSessionIndexNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: "sso/postgres"}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "sso_providers", tables: []string{"login_transactions_deletion_inventory_idx"}}}}, nil
}

// SSOProviderDeletionSessionIndexMigrations supplies the selected native
// concurrent index without executing it. Apply the Reference transactional
// plan first, then run this source under SSOProviderDeletionSessionIndexNamespace
// with the native migrations runner before initializing the selected graph.
func (s StoreSet) SSOProviderDeletionSessionIndexMigrations(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_sso_provider_deletion_session_index"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || !f.composed || f.ssoProviderDeletionSession == nil {
		return nil, identity.UnavailableError{}
	}
	history, err := ssoProviderDeletionSessionIndexHistory(ctx)
	if err != nil {
		return nil, err
	}
	return fixedMigrationSource(slices.Clone(history.history)), nil
}

func (s StoreSet) requireSSOProviderDeletionSessionMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/session/postgres", "sso/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 2 {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	var storage []migrationHistory
	for _, history := range catalog {
		if history.namespace == ssoProviderDeletionSessionSourceHistory || history.namespace == ssoProviderDeletionSessionOwnerHistory ||
			history.namespace == ssoProviderDeletionConsumerHistory || history.namespace == ssoProviderDeletionAdmissionHistory {
			storage = append(storage, history)
		}
	}
	present, err := readinessSchemaPresent(ctx, s.state, storage)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return s.requireSSOProviderDeletionSessionIndex(ctx)
}

func (s StoreSet) requireSSOProviderDeletionSessionIndex(ctx context.Context) error {
	var ready bool
	err := s.state.pool.Raw().QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('sso_providers.login_transactions_deletion_inventory_idx')
 AND i.indrelid=pg_catalog.to_regclass('sso_providers.login_transactions')
 AND i.indisvalid AND i.indisready AND i.indislive)`).Scan(&ready)
	if err != nil {
		return err
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
