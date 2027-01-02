package reference

import (
	"context"
	"strings"

	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Optional social linking appends native-owner histories after its real
// password/session prerequisites; every previously installed prefix is intact.
func (s StoreSet) socialOAuthMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil {
		return catalog, nil
	}
	accountOnly := f.socialOAuth == nil && f.enterpriseSessionSchema() == "" && (f.oneTap == nil || f.oneTap.complete == nil)
	if accountOnly && !f.directoryProviderSourceSchema().valid() {
		return catalog, nil
	}
	base := fixedMigrationSource(catalog[0].history)
	accounts := kernel.AccountMigrationSource{Base: base, Version: 2400}
	if accountOnly {
		// The canonical SSO provider prefix includes the v6 token vault, whose
		// native FK requires AccountMigrationSource. Reuse its social-kernel
		// allocation without selecting social or enterprise sign-in workflows.
		full, err := accounts.Load(ctx)
		if err != nil {
			return nil, err
		}
		return append(catalog, socialKernelMigrationHistory(full[len(base):])), nil
	}
	var err error
	catalog, err = counterPreparationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	aliases, err := (riskpg.CounterKeyVersionMigrationSource{Schema: s.state.config.Schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, migrationHistory{namespace: "identity_social_counter_keys", history: aliases, owners: map[migrations.Version]ModuleID{1: "identity/risk/postgres"}, guards: []migrationGuard{{version: 1, schema: s.state.config.Schema, columns: []string{"counter_charges.key_versions"}, functions: []string{"guard_counter_key_versions"}}}})
	preparation := kernel.AccountLinkPreparationMigrationSource{Base: accounts, Version: 2401}
	startErasure := kernel.OAuthRPPreparationErasureMigrationSource{Base: preparation, Version: 2402}
	linkErasure := kernel.AccountLinkPreparationErasureMigrationSource{Base: startErasure, Version: 2403}
	var accountHistory migrations.Source = kernel.AccountLinkPreparationErasureValidationMigrationSource{Base: linkErasure, Version: 2404}
	enterpriseSchema := f.enterpriseSessionSchema()
	refreshHistory := f.socialOAuth != nil && f.socialOAuth.refreshHistory
	unlinkHistory := f.socialOAuth != nil && (f.socialOAuth.unlink != nil || f.socialOAuth.unlinkRevocationHistory)
	if enterpriseSchema != "" || refreshHistory || unlinkHistory {
		expand := kernel.AccountUnlinkPreparationMigrationSource{Base: accountHistory, Version: 2405}
		accountHistory = kernel.AccountUnlinkPreparationValidationMigrationSource{Base: expand, Version: 2406}
	}
	if enterpriseSchema != "" || refreshHistory {
		// This is the existing account/preparation history, not a second copy of
		// the account tables. Every later enterprise suffix retains this rule.
		accountHistory = kernel.OAuthProviderRefreshErasureMigrationSource{Base: accountHistory, Version: 2407}
	}
	if enterpriseSchema != "" {
		start := kernel.SSOOIDCPreparationErasureMigrationSource{Base: accountHistory, Version: 2408}
		accountHistory = kernel.SSOOIDCCallbackPreparationErasureMigrationSource{Base: start, Version: 2409}
	}
	if f.enterpriseOAuth2 != nil || f.enterpriseSAML != nil {
		accountHistory = kernel.SSOOAuth2CallbackPreparationErasureMigrationSource{Base: accountHistory, Version: 2410}
	}
	if f.enterpriseSAML != nil || f.enterpriseOAuth2 != nil && f.enterpriseOAuth2.grantRefreshHistory {
		accountHistory = kernel.SSOEnterpriseGrantRefreshPreparationErasureMigrationSource{Base: accountHistory, Version: 2411}
	}
	if f.enterpriseSAML != nil {
		callback := kernel.SSOSAMLCallbackPreparationErasureMigrationSource{Base: accountHistory, Version: 2412}
		accountHistory = kernel.SSOSAMLStartPreparationErasureMigrationSource{Base: callback, Version: 2413}
		start := f.enterpriseSAML.logoutStart
		relayState := start != nil && start.relayState
		if f.enterpriseSAML.idpStorage || relayState {
			// Relay erasure replaces the same trigger and preserves the IdP
			// rule. Keep its predecessor even without the IdP sign-in route.
			accountHistory = kernel.SSOSAMLIDPConfirmationPreparationErasureMigrationSource{Base: accountHistory, Version: 2414}
		}
		if relayState {
			accountHistory = kernel.SSOSAMLLogoutRelayIssuePreparationErasureMigrationSource{Base: accountHistory, Version: 2415}
		}
	}
	full, err := accountHistory.Load(ctx)
	if err != nil {
		return nil, err
	}
	steps := full[len(catalog[0].history):]
	catalog = append(catalog, socialKernelMigrationHistory(steps))
	if f.socialOAuth == nil {
		if enterpriseSchema == "" {
			return catalog, nil // One Tap uses the same account history, not auth-code session issuance.
		}
		return appendOAuthSigninSessionMigration(ctx, catalog, enterpriseSchema)
	}
	schema := f.socialOAuth.schema
	rp, err := (oauthpg.MigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	vault, err := (oauthpg.TokenVaultMigrationSource{Schema: schema, Version: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	oauthHistory := migrationHistory{namespace: "identity_social_oauth", history: append(rp, vault...), owners: map[migrations.Version]ModuleID{1: "identity/oauth/postgres", 2: "identity/oauth/postgres"}, guards: []migrationGuard{{version: 1, schema: schema}, {version: 2, schema: schema, tables: []string{"token_sets"}}}}
	leadRetirement := false
	if f.oauthProxyPreview != nil {
		const previewVersion = 3
		bindings, err := (oauthpg.ProxyPreviewBindingMigrationSource{Schema: schema, Version: previewVersion}).Load(ctx)
		if err != nil {
			return nil, err
		}
		oauthHistory.history = append(oauthHistory.history, bindings...)
		oauthHistory.owners[previewVersion] = "identity/oauth/postgres"
		oauthHistory.guards = append(oauthHistory.guards, migrationGuard{version: previewVersion, schema: schema, tables: []string{"proxy_preview_bindings"}})
		// Every preview carries the retirement schema, with or without the
		// retirement writer, so that the expired state extends the retirement
		// clock-lead check and a later retirement changes nothing.
		plain, err := s.proxyPreviewPlainRetirementInstalled(ctx, schema)
		if err != nil {
			return nil, err
		}
		leadRetirement = !plain
		if !leadRetirement && (s.state.proxyPreviewRetirement != nil || s.state.proxyMaintenance.valid()) {
			retirement, guard, err := proxyRetirementMigrationSuffix(ctx, schema, kernel.OAuthProxyRetirePreview)
			if err != nil {
				return nil, err
			}
			oauthHistory.history = append(oauthHistory.history, retirement...)
			for _, step := range retirement {
				oauthHistory.owners[step.Version()] = "identity/oauth/postgres"
			}
			oauthHistory.guards = append(oauthHistory.guards, guard)
		}
		if phase := s.state.proxyMaintenance; phase.valid() {
			steps, guards, err := proxyMaintenanceMigrationSuffix(ctx, schema, kernel.OAuthProxyRetirePreview, phase)
			if err != nil {
				return nil, err
			}
			oauthHistory.history = append(oauthHistory.history, steps...)
			oauthHistory.guards = append(oauthHistory.guards, guards...)
			for _, step := range steps {
				oauthHistory.owners[step.Version()] = "identity/oauth/postgres"
			}
			if phase == OAuthProxyMaintenanceActivate {
				oauthHistory.activationBoundary = steps[len(steps)-1].Version()
			}
		}
	}
	catalog = append(catalog, oauthHistory)
	// Every preview deployment gets the clock lead. The preview retirement
	// schema follows it as the lead retirement history, unless the plain
	// retirement is already installed, which keeps its recorded stages and
	// which the clock lead then swaps. The expired binding state comes last.
	if f.oauthProxyPreview != nil {
		lead, err := proxyPreviewClockLeadMigrationHistory(ctx, schema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, lead)
		if leadRetirement {
			retirement, err := proxyPreviewLeadRetirementMigrationHistory(ctx, schema)
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, retirement)
		}
		expiry, err := proxyPreviewExpiryMigrationHistory(ctx, schema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, expiry)
	}
	if h := f.socialOAuth.http; h != nil && h.FormPost {
		formPost, err := (oauthpg.FormPostMigrationSource{Schema: schema, Version: 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		// The guard belongs to the step that introduces the constraint. A
		// deployment interrupted after version 1 keeps the constraint with
		// version 2 pending; that must stay a pending step, not a collision.
		catalog = append(catalog, migrationHistory{namespace: "identity_social_form_post", history: formPost, owners: map[migrations.Version]ModuleID{1: "identity/oauth/postgres", 2: "identity/oauth/postgres"}, guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"transactions.transactions_response_mode_form_post_check"}}}})
		if h.LinkStart {
			link, err := (oauthpg.FormPostLinkMigrationSource{Schema: schema, Version: 1}).Load(ctx)
			if err != nil {
				return nil, err
			}
			// The cutover keeps the canonical CHECK name and widens its
			// allowance to explicit linking; the guard recognises the wider
			// value, never the signin-only one under the same name.
			catalog = append(catalog, migrationHistory{namespace: "identity_social_form_post_link", history: link, owners: map[migrations.Version]ModuleID{1: "identity/oauth/postgres", 2: "identity/oauth/postgres", 3: "identity/oauth/postgres"}, guards: []migrationGuard{{version: 3, schema: schema, constraints: []string{"transactions.transactions_response_mode_form_post_check"}, constraintValue: "identity.account.link-start"}}})
			receipt, err := (oauthpg.FormPostLinkReceiptMigrationSource{Schema: schema, Version: 1}).Load(ctx)
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, migrationHistory{namespace: "identity_social_form_post_link_receipt", history: receipt, owners: map[migrations.Version]ModuleID{1: "identity/oauth/postgres", 2: "identity/oauth/postgres"}, guards: []migrationGuard{{version: 1, schema: schema, columns: []string{"transactions.form_post_received_at"}, constraints: []string{"transactions.transactions_form_post_received_check"}}}})
		}
	}
	if refreshHistory {
		refresh, err := socialOAuthRefreshMigrationHistory(ctx, schema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, refresh)
	}
	if f.socialOAuth.unlinkRevocationHistory {
		const version = 1
		steps, err := (oauthpg.UnlinkRevocationMigrationSource{Schema: schema, Version: version}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: "identity_social_unlink_revocation", history: steps,
			owners: map[migrations.Version]ModuleID{version: "identity/oauth/postgres"},
			guards: []migrationGuard{{version: version, schema: schema, tables: []string{"unlink_revocations"}}},
		})
	}
	if unlinkHistory {
		var predecessors []migrations.Migration
		for _, history := range catalog {
			for _, step := range history.history {
				if history.owners[step.Version()] == "identity/password/postgres" {
					predecessors = append(predecessors, step)
				}
			}
		}
		steps, err := (passwordpg.AccountUnlinkReauthenticationMigrationSource{Base: fixedMigrationSource(predecessors), Version: 43}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: "identity_social_unlink_password", history: steps[len(predecessors):],
			owners: map[migrations.Version]ModuleID{43: "identity/password/postgres", 44: "identity/password/postgres", 45: "identity/password/postgres"},
			guards: []migrationGuard{{version: 43, schema: "identity_password", columns: []string{"reauthentication_records.unlink_consumed_command_id"}}},
		})
	}
	if signin := f.socialOAuth.signin; signin != nil {
		return appendOAuthSigninSessionMigration(ctx, catalog, signin.sessionSchema)
	}
	if enterpriseSchema != "" {
		return appendOAuthSigninSessionMigration(ctx, catalog, enterpriseSchema)
	}
	return catalog, nil
}

func socialOAuthRefreshMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	const expiryVersion, validateExpiryVersion, receiptVersion = 3, 4, 5
	expiry, err := (oauthpg.TokenVaultOptionalExpiryMigrationSource{Schema: schema, Version: expiryVersion}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	receipts, err := (oauthpg.ProviderRefreshReceiptMigrationSource{Schema: schema, Version: receiptVersion}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	// This suffix can be selected before or after the independently owned
	// preview histories without changing the order of either ledger.
	return migrationHistory{
		namespace: "identity_social_oauth_refresh", history: append(expiry, receipts...),
		owners: map[migrations.Version]ModuleID{expiryVersion: "identity/oauth/postgres", validateExpiryVersion: "identity/oauth/postgres", receiptVersion: "identity/oauth/postgres"},
		guards: []migrationGuard{
			{version: expiryVersion, schema: schema, constraints: []string{"token_sets.token_sets_optional_expiry_pair"}},
			{version: receiptVersion, schema: schema, tables: []string{"provider_refresh_receipts"}},
		},
	}, nil
}

func socialKernelMigrationHistory(steps []migrations.Migration) migrationHistory {
	history := migrationHistory{namespace: "identity_social_kernel", history: steps, owners: map[migrations.Version]ModuleID{}, guards: []migrationGuard{{version: 2400, schema: "identity", tables: []string{"accounts", "account_credentials"}}}}
	for _, step := range steps {
		history.owners[step.Version()] = "identity/postgres"
	}
	return history
}

func appendOAuthSigninSessionMigration(ctx context.Context, catalog []migrationHistory, schema string) ([]migrationHistory, error) {
	// Enterprise always extends this physical prefix, even with no social
	// owner. Otherwise later social opt-in changes the installed enterprise
	// checksum and targets a constraint that enterprise already replaced.
	source := sessionpg.OAuthSigninMigrationSource{Schema: schema, Version: 1, ValidationVersion: 2, PreviousConstraint: sessionIssuancePredecessor(catalog, schema)}
	steps, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_social_signin_session", history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"session_issuances.session_issuances_purpose_oauth_v1"}}}}), nil
}

func sessionIssuancePredecessor(catalog []migrationHistory, schema string) string {
	previous := "session_issuances_purpose_check"
	for _, history := range catalog {
		for _, guard := range history.guards {
			if guard.schema != schema {
				continue
			}
			for _, constraint := range guard.constraints {
				if strings.HasPrefix(constraint, "session_issuances.session_issuances_purpose_") {
					previous = strings.TrimPrefix(constraint, "session_issuances.")
				}
			}
		}
	}
	return previous
}

// socialOAuthUserAnonymizationMigrationCatalog appends the identity/oauth
// anonymization history after the kernel cascade it references. The
// expansion guard belongs to the step that adds the acknowledgement table.
func (s StoreSet) socialOAuthUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || n.oauth == nil {
		return catalog, nil
	}
	const version = 1
	steps, err := (oauthpg.UserAnonymizeMigrationSource{Schema: n.oauthSchema, Version: version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_social_user_anonymization", history: steps,
		owners: map[migrations.Version]ModuleID{version: "identity/oauth/postgres", version + 1: "identity/oauth/postgres"},
		guards: []migrationGuard{{version: version, schema: n.oauthSchema, tables: []string{"user_anonymize_acknowledgements"}}},
	}), nil
}
