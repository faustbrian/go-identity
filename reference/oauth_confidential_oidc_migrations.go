package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

const oauthConfidentialOIDCMigrationVersion = 6
const oauthConfidentialOIDCLogoutMigrationVersion = 7
const oauthConfidentialOIDCHumanExchangeMigrationVersion = 7
const oauthConfidentialOIDCPairwiseMigrationVersion = 7
const oauthPublicOIDCMigrationVersion = 7
const oauthPublicOIDCSilentMigrationVersion = 8
const oauthPublicOIDCLogoutMigrationVersion = 8
const oauthOIDCClientUpdateMigrationVersion = 9
const oauthDynamicRegistrationMigrationVersion = 10

const oauthPublicOIDCLogoutHistory = "identity_oauth_public_oidc_logout"
const oauthOIDCClientUpdateHistory = "identity_oauth_oidc_client_metadata_updates"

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

func oauthConfidentialOIDCSelectedMigrationHistory(ctx context.Context, selected *oauthConfidentialOIDCState) (migrationHistory, error) {
	history, err := oauthConfidentialOIDCMigrationHistory(ctx, selected.schema)
	if err != nil {
		return history, err
	}
	if selected.humanExchange {
		steps, err := (oauthpg.HumanCodeExchangeMigrationSource{Base: fixedMigrationSource(history.history), Schema: selected.schema, Version: oauthConfidentialOIDCHumanExchangeMigrationVersion}).Load(ctx)
		if err != nil {
			return migrationHistory{}, err
		}
		history.history = steps
		history.owners[oauthConfidentialOIDCHumanExchangeMigrationVersion] = "oauth-server/postgres"
		history.guards = append(history.guards, migrationGuard{version: oauthConfidentialOIDCHumanExchangeMigrationVersion, schema: selected.schema,
			columns: []string{"artifacts.human_code_exchange", "artifacts.metadata_version"}, constraints: []string{"artifacts.artifacts_human_code_exchange_shape"}})
		return history, nil
	}
	if selected.public {
		steps, err := (oauthpg.ClientPublicMigrationSource{Base: fixedMigrationSource(history.history), Schema: selected.schema, Version: oauthPublicOIDCMigrationVersion}).Load(ctx)
		if err != nil {
			return migrationHistory{}, err
		}
		history.history = steps
		history.owners[oauthPublicOIDCMigrationVersion] = "oauth-server/postgres"
		history.guards = append(history.guards, migrationGuard{version: oauthPublicOIDCMigrationVersion, schema: selected.schema,
			constraints: []string{"managed_clients.managed_client_secret_class"}})
		if selected.silent {
			steps, err = (oauthpg.ConsentExpiryMigrationSource{Base: fixedMigrationSource(history.history), Schema: selected.schema, Version: oauthPublicOIDCSilentMigrationVersion}).Load(ctx)
			if err != nil {
				return migrationHistory{}, err
			}
			history.history = steps
			history.owners[oauthPublicOIDCSilentMigrationVersion] = "oauth-server/postgres"
			history.guards = append(history.guards, migrationGuard{version: oauthPublicOIDCSilentMigrationVersion, schema: selected.schema,
				columns:     []string{"consents.expires_at", "artifacts.silent_code"},
				constraints: []string{"consents.consent_expiry_bounded", "artifacts.artifacts_silent_code"}})
		}
		return history, nil
	}
	if selected.logout == nil {
		return history, nil
	}
	steps, err := (oauthpg.EndSessionMigrationSource{Base: fixedMigrationSource(history.history), Schema: selected.schema, Version: oauthConfidentialOIDCLogoutMigrationVersion}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	history.history = steps
	history.owners[oauthConfidentialOIDCLogoutMigrationVersion] = "oauth-server/postgres"
	history.guards = append(history.guards, migrationGuard{version: oauthConfidentialOIDCLogoutMigrationVersion, schema: selected.schema,
		tables:  []string{"issued_id_token_hints", "end_session_original"},
		columns: []string{"issued_id_token_hints.digest", "issued_id_token_hints.grant_id", "issued_id_token_hints.tenant_id", "issued_id_token_hints.client_id", "issued_id_token_hints.command_id", "issued_id_token_hints.projection"}})
	return history, nil
}

func oauthConfidentialOIDCPairwiseMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	base, err := oauthConfidentialOIDCMigrationHistory(ctx, schema)
	if err != nil {
		return migrationHistory{}, err
	}
	steps, err := (oauthpg.PairwiseMigrationSource{
		Base: fixedMigrationSource(base.history), Schema: schema, Version: oauthConfidentialOIDCPairwiseMigrationVersion,
	}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	// Pairwise and browser logout are independent selections. Keep the
	// pairwise addition in its own ledger so neither rewrites the issuer's
	// installed prefix or reserves the other's position in that ledger.
	return migrationHistory{
		namespace: "identity_oauth_confidential_oidc_pairwise",
		history:   steps[len(base.history):],
		owners:    map[migrations.Version]ModuleID{oauthConfidentialOIDCPairwiseMigrationVersion: "oauth-server/postgres"},
		guards: []migrationGuard{{version: oauthConfidentialOIDCPairwiseMigrationVersion, schema: schema,
			tables: []string{"subject_keys", "subject_selection", "subject_bindings", "grant_subject_bindings"}}},
	}, nil
}

func oauthPublicOIDCLogoutMigrationHistory(ctx context.Context, selected *oauthConfidentialOIDCState) (migrationHistory, error) {
	// The native suffix follows the immutable public-client prefix. Optional
	// consent expiry has a separately installed v8 in the issuer ledger and must
	// not change this independent logout migration's original identity.
	publicBase := *selected
	publicBase.silent, publicBase.logout = false, nil
	base, err := oauthConfidentialOIDCSelectedMigrationHistory(ctx, &publicBase)
	if err != nil {
		return migrationHistory{}, err
	}
	steps, err := (oauthpg.EndSessionMigrationSource{
		Base: fixedMigrationSource(base.history), Schema: selected.schema, Version: oauthPublicOIDCLogoutMigrationVersion,
	}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	// Public-client v7 and optional silent v8 already own their issuer history.
	// Keep native logout in its own suffix ledger, as for pairwise subjects, so
	// enabling it cannot rewrite either published prefix or reuse silent's slot.
	return migrationHistory{
		namespace: oauthPublicOIDCLogoutHistory,
		history:   steps[len(base.history):],
		owners:    map[migrations.Version]ModuleID{oauthPublicOIDCLogoutMigrationVersion: "oauth-server/postgres"},
		guards: []migrationGuard{{version: oauthPublicOIDCLogoutMigrationVersion, schema: selected.schema,
			tables:  []string{"issued_id_token_hints", "end_session_original"},
			columns: []string{"issued_id_token_hints.digest", "issued_id_token_hints.grant_id", "issued_id_token_hints.tenant_id", "issued_id_token_hints.client_id", "issued_id_token_hints.command_id", "issued_id_token_hints.projection"}}},
	}, nil
}

func oauthOIDCClientUpdateMigrationHistory(ctx context.Context, base migrationHistory, schema string) (migrationHistory, error) {
	steps, err := (oauthpg.ClientUpdateMigrationSource{
		Base: fixedMigrationSource(base.history), Schema: schema, Version: oauthOIDCClientUpdateMigrationVersion,
	}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	// Keep the published issuer prefix independent of the update selection.
	// Installation and readiness must require the same native suffix and guard.
	return migrationHistory{
		namespace: oauthOIDCClientUpdateHistory,
		history:   steps[len(base.history):],
		owners:    map[migrations.Version]ModuleID{oauthOIDCClientUpdateMigrationVersion: "oauth-server/postgres"},
		guards: []migrationGuard{{version: oauthOIDCClientUpdateMigrationVersion, schema: schema,
			constraints: []string{"managed_clients.managed_client_independent_authority"}}},
	}, nil
}

func oauthConfidentialOIDCLogoutSessionMigrationCatalog(ctx context.Context, catalog []migrationHistory, schema string) ([]migrationHistory, error) {
	index := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == enterpriseOIDCLogoutSessionHistory })
	if index < 0 {
		// The shared native expansion preserves installed administrative purposes
		// and already admits RP logout. The legacy issuer-only suffix would
		// replace that predicate and cannot follow an installed SSO expansion.
		var err error
		catalog, err = appendEnterpriseOIDCLogoutSessionMigrations(ctx, catalog, schema)
		if err != nil {
			return nil, err
		}
		index = len(catalog) - 1
	}
	result := slices.Clone(catalog)
	history := &result[index]
	history.guards = slices.Clone(history.guards)
	guard := slices.IndexFunc(history.guards, func(g migrationGuard) bool {
		return g.schema == schema && slices.Contains(g.constraints, "session_revocations."+enterpriseOIDCLogoutSessionConstraint)
	})
	if guard < 0 {
		return nil, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_logout_session"}
	}
	history.guards[guard].constraintValue = "'identity.oauth-server.end-session'"
	return result, nil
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
	if f.oauthConfidentialOIDC.selectedMaximumAge {
		catalog, err = oauthSelectedMaximumAgeMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	history, err := oauthConfidentialOIDCSelectedMigrationHistory(ctx, f.oauthConfidentialOIDC)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, history)
	if f.oauthConfidentialOIDC.registration != nil {
		registration, err := oauthDynamicRegistrationMigrationHistory(ctx, history, f.oauthConfidentialOIDC.schema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, registration)
	}
	if selected := f.oauthConfidentialOIDC.clientMutations; selected != nil && selected.update {
		updates, err := oauthOIDCClientUpdateMigrationHistory(ctx, history, f.oauthConfidentialOIDC.schema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, updates)
	}
	if f.oauthConfidentialOIDC.public && f.oauthConfidentialOIDC.logout != nil {
		logout, err := oauthPublicOIDCLogoutMigrationHistory(ctx, f.oauthConfidentialOIDC)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, logout)
	}
	if f.oauthConfidentialOIDC.pairwise != nil {
		subjects, err := oauthConfidentialOIDCPairwiseMigrationHistory(ctx, f.oauthConfidentialOIDC.schema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, subjects)
	}
	if f.oauthConfidentialOIDC.logout != nil {
		return oauthConfidentialOIDCLogoutSessionMigrationCatalog(ctx, catalog, f.oauthConfidentialOIDC.sessionSchema)
	}
	return catalog, nil
}

func (s StoreSet) requireOAuthConfidentialOIDCMigrations(ctx context.Context) error {
	selected := s.state.features.oauthConfidentialOIDC
	modules := []ModuleID{"oauth-server/postgres"}
	if selected.selectedMaximumAge {
		modules = append(modules, "identity/postgres")
	}
	version := uint64(oauthConfidentialOIDCMigrationVersion)
	if selected.humanExchange {
		version = oauthConfidentialOIDCHumanExchangeMigrationVersion
	}
	if selected.public {
		version = oauthPublicOIDCMigrationVersion
		if selected.silent {
			version = oauthPublicOIDCSilentMigrationVersion
		}
	}
	if selected.logout != nil {
		modules = append(modules, "identity/session/postgres")
		if selected.public {
			version = oauthPublicOIDCLogoutMigrationVersion
		} else {
			version = oauthConfidentialOIDCLogoutMigrationVersion
		}
	}
	if selected.pairwise != nil {
		version = max(version, oauthConfidentialOIDCPairwiseMigrationVersion)
	}
	if selected.clientMutations != nil && selected.clientMutations.update {
		version = max(version, oauthOIDCClientUpdateMigrationVersion)
	}
	if selected.registration != nil {
		version = max(version, oauthDynamicRegistrationMigrationVersion)
	}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != len(modules) {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		wrongIssuerVersion := status.Module == "oauth-server/postgres" && status.CurrentVersion != version
		if status.Compatibility != MigrationCompatible || wrongIssuerVersion {
			return identity.UnavailableError{}
		}
	}
	history, err := oauthConfidentialOIDCSelectedMigrationHistory(ctx, selected)
	if err != nil {
		return err
	}
	required := []migrationHistory{history}
	if selected.selectedMaximumAge {
		catalog, err := s.migrationCatalog(ctx)
		if err != nil {
			return err
		}
		index := slices.IndexFunc(catalog, func(h migrationHistory) bool {
			return slices.ContainsFunc(h.history, func(step migrations.Migration) bool {
				return step.Version() == oauthSelectedMaximumAgeMigrationVersion && step.Name() == "identity_oauth_reauthentication"
			})
		})
		if index < 0 {
			return identity.UnavailableError{}
		}
		required = append(required, catalog[index])
	}
	if selected.registration != nil {
		registration, err := oauthDynamicRegistrationMigrationHistory(ctx, history, selected.schema)
		if err != nil {
			return err
		}
		required = append(required, registration)
	}
	if selected.clientMutations != nil && selected.clientMutations.update {
		updates, err := oauthOIDCClientUpdateMigrationHistory(ctx, history, selected.schema)
		if err != nil {
			return err
		}
		required = append(required, updates)
	}
	if selected.public && selected.logout != nil {
		logout, err := oauthPublicOIDCLogoutMigrationHistory(ctx, selected)
		if err != nil {
			return err
		}
		required = append(required, logout)
	}
	if selected.logout != nil {
		catalog, err := s.migrationCatalog(ctx)
		if err != nil {
			return err
		}
		var sharedSessionHistory bool
		for _, h := range catalog {
			if h.namespace == enterpriseOIDCLogoutSessionHistory {
				required = append(required, h)
				sharedSessionHistory = true
			}
		}
		if !sharedSessionHistory {
			return identity.UnavailableError{}
		}
	}
	if selected.pairwise != nil {
		subjects, err := oauthConfidentialOIDCPairwiseMigrationHistory(ctx, selected.schema)
		if err != nil {
			return err
		}
		required = append(required, subjects)
	}
	present, err := readinessSchemaPresent(ctx, s.state, required)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
