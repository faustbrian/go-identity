package reference

// userAnonymizationConsumerProbe names one table that holds a lifecycle
// consumer's rows for a user. predicate selects the rows of tenant $1 and user
// $2. function, when set, is a regprocedure the predicate calls; a table
// without it cannot be searched, so the consumer cannot be proven absent.
type userAnonymizationConsumerProbe struct {
	schema, table, predicate, function string
}

// userAnonymizationConsumerEntry is what the composition owner knows about one
// frozen lifecycle consumer.
type userAnonymizationConsumerEntry struct {
	id string
	// composed reports whether a graph with this configuration composes the
	// consumer. Startup records every composed consumer durably.
	composed func(StoreConfiguration, referenceWorkflowProfiles) bool
	// namespaces are the go-migrations ledgers (public.golib_migrations_<ns>)
	// that only a graph composing the consumer installs. A ledger with any
	// row proves an earlier composition.
	namespaces []string
	// witnessed reports that namespaces record every earlier composition,
	// including those made before the composition ledger existed.
	witnessed bool
	// probes find the user's rows in the consumer's PostgreSQL storage.
	probes []userAnonymizationConsumerProbe
	// offPG marks a consumer whose data lives outside this database, so its
	// storage cannot be searched from the settlement transaction.
	offPG bool
	// always names why user anonymization always composes this consumer.
	always string
	// unknowable names why its storage cannot be located while it is not
	// composed, so absence can never be proven.
	unknowable string
	// noProbe explains a PostgreSQL consumer without storage probes.
	noProbe string
}

const userAnonymizationForcedConsumer = "user anonymization refuses a graph without it"

func userAnonymizationAlways(StoreConfiguration, referenceWorkflowProfiles) bool { return true }

func userAnonymizationScimComposed(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
	return scimSelected(c)
}

func userAnonymizationOAuthServerComposed(c StoreConfiguration, p referenceWorkflowProfiles) bool {
	return c.OAuthWorkload != nil || c.OAuthDevice != nil || c.OAuthConfidentialOIDC != nil || c.OAuthPublicOIDC != nil ||
		c.OAuthUserAPIKeyExchange != nil || c.OAuthOrganizationAPIKeyExchange != nil || oauthServerProfileSelected(p) ||
		c.RetainOAuthUserAPIKeyExchangeHistorySchema != "" || c.RetainOAuthOrganizationAPIKeyExchangeHistorySchema != "" ||
		len(userAnonymizationOAuthServerSchemas(c, p)) != 0
}

// userAnonymizationConsumerMap covers identity.UserAnonymizeConsumers()
// exactly, in its order.
var userAnonymizationConsumerMap = []userAnonymizationConsumerEntry{
	{id: "identity/session", composed: userAnonymizationAlways, always: userAnonymizationForcedConsumer},
	{id: "identity/session/valkey", offPG: true,
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.Session != nil && c.Session.Cache != nil
		},
		namespaces: []string{"identity_session_canonical_cache_checkpoint", "identity_session_family_cache_checkpoint",
			"identity_session_cache_anonymization_progress", "identity_session_cache_anonymization_ack"}},
	{id: "identity/password", composed: userAnonymizationAlways, always: userAnonymizationForcedConsumer},
	{id: "identity/email",
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.Email != nil || c.EmailOTPReset != nil
		},
		// Password signup writes the email verification ledger in the
		// identity_registration history, so it composes identity/email too.
		namespaces: []string{"identity_registration"},
		probes: []userAnonymizationConsumerProbe{
			{schema: "identity", table: "identifiers", predicate: "tenant_id=$1 AND user_id=$2 AND kind='email'"},
			{schema: "identity", table: "email_verifications", predicate: "tenant_id=$1 AND user_id=$2"},
			{schema: "identity", table: "email_verification_history", predicate: "tenant_id=$1 AND user_id=$2"},
			{schema: "identity", table: "email_verification_tracking", predicate: "tenant_id=$1 AND user_id=$2"},
		}},
	{id: "identity/phone",
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.Phone != nil || c.PhoneChange != nil || c.PhoneRemoval != nil || c.PhoneSignin != nil || c.PhoneOTPSignin != nil ||
				c.PhonePasswordReset != nil || c.PhoneSignup != nil
		},
		probes: []userAnonymizationConsumerProbe{
			{schema: "identity", table: "identifiers", predicate: "tenant_id=$1 AND user_id=$2 AND kind='phone'"},
			{schema: "identity", table: "phone_verification_history", predicate: "tenant_id=$1 AND user_id=$2"},
			{schema: "identity", table: "phone_verification_tracking", predicate: "tenant_id=$1 AND user_id=$2"},
		}},
	{id: "identity/otp", composed: userAnonymizationAlways, always: userAnonymizationForcedConsumer},
	{id: "identity/mfa", composed: userAnonymizationAlways, always: userAnonymizationForcedConsumer},
	{id: "webauthn", composed: userAnonymizationAlways, always: userAnonymizationForcedConsumer + " (Passkey composes WebAuthn)"},
	{id: "passkey", composed: userAnonymizationAlways, always: userAnonymizationForcedConsumer},
	{id: "identity/oauth",
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.SocialOAuth != nil || c.HTTPSocialOAuth != nil
		},
		namespaces: []string{"identity_social_oauth", "identity_social_user_anonymization", "identity_social_unlink_revocation", "identity_social_oauth_refresh"},
		unknowable: "its token and transaction tables live in the configured social OAuth schema, which has no default"},
	{id: "identity/oauth/onetap",
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.OneTap != nil || c.HTTPOneTap != nil
		},
		namespaces: []string{"identity_onetap_kernel", "identity_onetap_preauth", "identity_onetap_oauth", "identity_onetap_session", "identity_onetap_signup_factors"},
		unknowable: "its transactions live in the configured One Tap schema, which has no default"},
	{id: "identity/oauth/proxy", offPG: true,
		composed:   func(c StoreConfiguration, _ referenceWorkflowProfiles) bool { return c.OAuthProxyPreview != nil },
		namespaces: []string{"identity_social_proxy_user_anonymization"}},
	{id: "identity/apikey", witnessed: true,
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.APIKey != nil || c.HTTPAPIKey != nil || c.HTTPAPIKeyDeleteExpired != nil
		},
		namespaces: []string{"identity_api_keys", "identity_api_key_user_deletion", "identity_api_key_organization_owner", "identity_api_key_quotas",
			"identity_api_key_retained_revision", "identity_api_key_usage", "identity_api_key_organization_archive", UserAnonymizationAPIKeyMigrationNamespace},
		probes: []userAnonymizationConsumerProbe{{schema: "identity_api_keys", table: "keys", predicate: "tenant_id=$1 AND user_id=$2"}}},
	{id: "identity/apikey/valkey", offPG: true,
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.APIKey != nil && (c.APIKey.Valkey != nil || c.APIKey.OrganizationValkey != nil)
		}},
	{id: "identity/impersonation", witnessed: true,
		composed:   func(c StoreConfiguration, _ referenceWorkflowProfiles) bool { return c.Impersonation != nil },
		namespaces: []string{"identity_impersonation", "identity_impersonation_inventory_search", "identity_impersonation_user_anonymization"},
		probes: []userAnonymizationConsumerProbe{
			{schema: "identity_impersonation", table: "grants", predicate: "tenant_id=$1 AND (requester_id=$2 OR target_id=$2)"},
			{schema: "identity_impersonation", table: "approvals", predicate: "tenant_id=$1 AND (requester_id=$2 OR target_id=$2 OR approver_id=$2)"},
			{schema: "identity_impersonation", table: "active_grants", predicate: "tenant_id=$1 AND (actor_id=$2 OR target_id=$2 OR approver_id=$2)"},
			{schema: "identity_impersonation", table: "denials", predicate: "tenant_id=$1 AND (requester_id=$2 OR target_id=$2 OR denier_id=$2)"},
			{schema: "identity_impersonation", table: "revocations", predicate: "tenant_id=$1 AND (revoker_id=$2 OR requester_id=$2 OR target_id=$2)"},
			{schema: "identity_impersonation", table: "stops", predicate: "tenant_id=$1 AND (actor_id=$2 OR target_id=$2)"},
		}},
	{id: "identity/i18n", witnessed: true,
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.LocalePreferences != nil || c.LocalePreferenceReadOnly != nil || c.HTTPLocalePreferences != nil || c.RetainLocalePreferenceHistory
		},
		namespaces: []string{"identity_i18n", "identity_i18n_user_anonymization", "identity_i18n_user_anonymization_index"},
		probes: []userAnonymizationConsumerProbe{
			{schema: "identity_i18n", table: "preferences", predicate: "tenant_id=$1 AND subject_id=$2"},
			{schema: "identity_i18n", table: "preference_updates", predicate: "tenant_id=$1 AND subject_id=$2"},
		}},
	{id: "organization", witnessed: true,
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.Organization != nil || c.HTTPOrganization != nil
		},
		namespaces: []string{OrganizationMigrationNamespace, "identity_organization_kernel", "identity_organization_teams", "identity_organization_roles"},
		probes: []userAnonymizationConsumerProbe{
			{schema: "organization", table: "memberships", predicate: "tenant_id=$1 AND user_id=$2"},
			{schema: "organization", table: "team_memberships", predicate: "tenant_id=$1 AND user_id=$2"},
			{schema: "organization", table: "invitations", predicate: "tenant_id=$1 AND recipient_user_id=$2"},
			{schema: "organization", table: "role_bindings", predicate: "tenant_id=$1 AND user_id=$2"},
		}},
	{id: "sso",
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.enterpriseSSOComposed() || ssoSelected(c)
		},
		namespaces: []string{"identity_enterprise_oidc", "identity_enterprise_saml", "identity_enterprise_oauth2", "identity_sso_enforcement",
			"identity_sso_domain_verification", userAnonymizationSSONamespace, userAnonymizationSSOTokenErasureNamespace},
		probes: []userAnonymizationConsumerProbe{{schema: "sso_providers", table: "provider_login_token_sets", predicate: "tenant_id=$1 AND user_id=$2"}}},
	{id: "scim", composed: userAnonymizationScimComposed,
		namespaces: []string{"identity_scim_connection_deletion_preparation", "identity_scim_standalone_preparation",
			"identity_org_managed_scim_replace_successor", "identity_org_managed_scim_patch_successor", "identity_org_managed_scim_bulk_successor"},
		probes: []userAnonymizationConsumerProbe{{schema: "scim", table: "users", predicate: "tenant_id=$1 AND user_id=$2"}}},
	{id: "scim/organization", composed: userAnonymizationScimComposed,
		namespaces: []string{"identity_sso_provider_scim_org_consumer"},
		probes: []userAnonymizationConsumerProbe{
			{schema: "organization", table: "directory_membership_grants", predicate: "tenant_id=$1 AND user_id=$2"},
			{schema: "organization", table: "directory_team_member_sources", predicate: "tenant_id=$1 AND user_id=$2"},
			{schema: "organization", table: "directory_team_role_grants", predicate: "tenant_id=$1 AND user_id=$2"},
			{schema: "organization", table: "directory_team_grants", predicate: "tenant_id=$1 AND user_id=$2"},
		}},
	{id: "oauth-server", composed: userAnonymizationOAuthServerComposed,
		unknowable: "its grants and consents live in the configured OAuth server schemas, which have no default"},
	{id: "oauth-server/oidc",
		composed: func(c StoreConfiguration, p referenceWorkflowProfiles) bool {
			return c.OAuthConfidentialOIDC != nil || c.OAuthPublicOIDC != nil || oidcProfileSelected(p)
		},
		unknowable: "its subject bindings live in the configured OpenID provider schema, which has no default"},
	{id: "identity/risk", composed: userAnonymizationAlways, always: "the risk store is always composed"},
	{id: "identity/delivery",
		composed:   func(c StoreConfiguration, _ referenceWorkflowProfiles) bool { return c.Delivery != nil },
		namespaces: []string{userAnonymizationQueuedDeliveryNamespace, UserAnonymizationQueuedDeliveryIndexNamespace, UserAnonymizationExpiredDeliveryIndexNamespace},
		// Intents carry no user column; the user is projected from the binding.
		probes: []userAnonymizationConsumerProbe{{schema: "identity", table: "delivery_intents",
			predicate: `tenant_id=$1 AND identity.delivery_binding_user(binding_aad) COLLATE "C"=$2::identity.directory_id`,
			function:  "identity.delivery_binding_user(bytea)"}}},
	{id: "authorization", composed: userAnonymizationAlways, always: "the authorization store is always composed"},
	{id: "authorization/valkey", offPG: true,
		composed: func(c StoreConfiguration, _ referenceWorkflowProfiles) bool {
			return c.SSOProviderDeletionAuthorizationCache != nil || c.SSOProviderDeletionAuthorizationCacheHistory
		},
		namespaces: []string{"identity_sso_provider_sso_consumer"}},
	// Composition follows the graph's catalog: every capability-issuing
	// feature installs the identity_capability history.
	{id: "capability/postgres", witnessed: true,
		composed:   func(StoreConfiguration, referenceWorkflowProfiles) bool { return false },
		namespaces: []string{"identity_capability"},
		probes:     []userAnonymizationConsumerProbe{{schema: "public", table: "capability_identity_one_use", predicate: "tenant_id=$1 AND subject_id=$2"}}},
	{id: "audit", composed: userAnonymizationAlways, always: "the audit store is always composed"},
}

func userAnonymizationConsumerEntryFor(id string) (userAnonymizationConsumerEntry, bool) {
	for _, entry := range userAnonymizationConsumerMap {
		if entry.id == id {
			return entry, true
		}
	}
	return userAnonymizationConsumerEntry{}, false
}
