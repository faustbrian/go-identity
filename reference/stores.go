// Package reference owns deployment composition for the identity platform.
// This development slice composes PostgreSQL-journaled Valkey velocity recovery
// and optional native OTP Send/delivery. It is not the complete reference server.
package reference

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	nativevalkey "github.com/valkey-io/valkey-go"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
	riskvalkey "github.com/faustbrian/go-identity/risk/valkey"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	oauthserverpg "github.com/faustbrian/go-oauth-server/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// ReferenceDependencies supplies deployment resources, never domain stores or
// workflow callbacks. PostgreSQL remains caller-owned, including after Close.
// Its pool configuration and callbacks must satisfy go-postgres's contract.
// EnvelopeKeys and DeliverySender are required only for selected OTP/delivery.
// They remain caller-owned, cooperative bounded, concurrency-safe dependencies.
type ReferenceDependencies struct {
	PostgreSQL     *database.Pool
	EnvelopeKeys   envelope.KeyProvider
	DeliverySender delivery.Sender
	// OrganizationRoleProjectionClient is required only by Organization.RoleProjection.
	// The caller owns its deployment isolation, credentials and closure after the
	// graph drains. Composition never connects or closes this borrowed client.
	OrganizationRoleProjectionClient nativevalkey.Client
	// AuditReader and AuditWriter use separately provisioned audit roles and
	// are required only for selected audit investigation. The caller owns both.
	AuditReader *pgxpool.Pool
	AuditWriter *pgxpool.Pool
	// AuditRetention uses the separately provisioned audit retention role and
	// is required only for selected offline retention deletion.
	AuditRetention *pgxpool.Pool
}

// StoreConfiguration contains selected adapter configuration exactly once.
// Select exactly one of Velocity and DurableAdmission. OTP and Delivery must
// be selected together. Zero is
// invalid. Construction copies configuration. Concurrent input mutation during
// construction is forbidden. No optional feature is silently enabled.
type StoreConfiguration struct {
	// SecurityKeys selects security-key MFA factor storage for every MFA owner
	// the graph composes; see SecurityKeyConfiguration. With AdminMFAReset it
	// requires OTP factor storage, which administrative reset locks with every
	// other factor. The graph installs that storage and the shared selection
	// counts it.
	SecurityKeys *SecurityKeyConfiguration
	// AdminMFAReset selects the native Go-only reset approval and execution.
	AdminMFAReset *AdminMFAResetConfiguration
	// RetainAdminMFAResetHistory keeps reset storage without selecting reset.
	RetainAdminMFAResetHistory bool
	// RetainSecurityKeyEnrollmentHistory keeps the security-key enrollment
	// password purpose history (identity_security_key_password) without
	// selecting SecurityKeys.Enrollment. Keep it when disabling enrollment on
	// a database that installed it. It requires SecurityKeys.
	RetainSecurityKeyEnrollmentHistory bool
	// RetainSecurityKeyStepUpHistory keeps the security-key step-up proof
	// storage history (identity_mfa_security_key version 54) without
	// selecting SecurityKeys.StepUp. Keep it when deselecting the step-up on
	// a database that installed it. It requires SecurityKeys. Proof erasure
	// authenticates each proof with the step-up's verification keys, so a
	// graph that retains the history with the step-up deselected and selects
	// MFA material cleanup also sets SecurityKeys.RetainedStepUp.
	RetainSecurityKeyStepUpHistory bool
	// RetainSecurityKeyRemovalHistory keeps the self-service security-key
	// removal history (identity_mfa_security_key versions 55 to 57: the
	// step-up proof target expansion, its validation and the removal effect
	// table) without selecting SecurityKeys.Removal. Keep it when deselecting
	// the removal on a database that installed it. It requires the step-up
	// history, selected or retained.
	RetainSecurityKeyRemovalHistory bool
	// RetainSecurityKeyDisableHistory keeps the security-key disable history
	// (identity_mfa_security_key versions 58 to 60: the disable CHECK
	// expansion, its validation and the cutover to the canonical names, and
	// the disable session disposition) without selecting
	// SecurityKeys.Disable. Keep it when deselecting the disable on a
	// database that installed it. It requires the removal history, selected
	// or retained.
	RetainSecurityKeyDisableHistory bool
	// CanonicalLifecycleOutboxHistory selects the upstream canonical identity
	// outbox history for native lifecycle owners composed outside the graph,
	// such as the managed HIBP lifecycle. Its steps are native-only: run
	// identityoutbox.CanonicalLifecycleMigrationSource with the native runner
	// on the existing identity_outbox ledger after the Reference migrations.
	CanonicalLifecycleOutboxHistory bool
	// AdminMFARecoveryIssue selects separate Go-only recovery issuance.
	AdminMFARecoveryIssue *AdminMFARecoveryIssueConfiguration
	// RetainAdminMFARecoveryIssueHistory keeps issuance storage and its native
	// concurrent migration source when issuance is disabled.
	RetainAdminMFARecoveryIssueHistory bool
	// SSOProviderDeletionAuthorizationCacheHistory retains the native proof
	// schema independently of runtime cache acknowledgement selection.
	SSOProviderDeletionAuthorizationCacheHistory bool
	// SSOProviderDeletionAuthorizationCache selects the native Go cache-ack port.
	SSOProviderDeletionAuthorizationCache *SSOProviderDeletionAuthorizationCacheConfiguration
	// SSOProviderDeletionSessionCacheHistory retains native progress after
	// disabling cache continuation. Requires the original Session continuation;
	// does not select Valkey, cache invalidation or receipt application.
	SSOProviderDeletionSessionCacheHistory bool
	// SSOProviderDeletionSessionCache selects only the graph-owned cache
	// continuation. Requires its installed history and Session.Cache.
	SSOProviderDeletionSessionCache *SSOProviderDeletionSessionCacheConfiguration
	// LocalePreferences selects native saved-language preferences for the
	// default password cookie or an explicit OTP session profile. It does not
	// expose any HTTP routes.
	LocalePreferences *LocalePreferenceConfiguration
	// LocalePreferenceReadOnly selects the native session profile for saved-language GET.
	LocalePreferenceReadOnly *LocalePreferenceReadOnlyConfiguration
	// HTTPLocalePreferences optionally mounts saved-language read and/or set on
	// the selected native session owner. Native selection alone remains private.
	HTTPLocalePreferences *HTTPLocalePreferencesConfiguration
	// RetainLocalePreferenceHistory preserves installed migration history when
	// the native feature is disabled.
	RetainLocalePreferenceHistory bool

	// GlobalAuthorityAdvance selects a private platform operator for this
	// graph's exact deployment. It never mounts an HTTP route.
	GlobalAuthorityAdvance *kernel.GlobalAuthorityAdvanceServiceConfig
	// RetainGlobalAuthorityAdvanceHistory keeps the installed native history
	// visible without enabling the operator handle. A primary that ever
	// composed the advance also has the consumer shape chain applied, so set
	// RetainGlobalConsumerShapeHistory too when deselecting it.
	RetainGlobalAuthorityAdvanceHistory bool
	// RetainGlobalConsumerShapeHistory keeps the global-consumer
	// acknowledgement-shape chain (proxy, risk and One Tap, 1501-1506) visible
	// when the advance is deselected but its history retained. A composed
	// advance always lists the chain. It requires the advance history.
	RetainGlobalConsumerShapeHistory bool
	// UserStatusAdministration selects authenticated native ban and unban.
	// It does not select HTTP routes or lifecycle cleanup consumers.
	UserStatusAdministration *UserStatusAdministrationConfiguration
	// AuditRetentionPolicyAdministration opts in to the direct Go online
	// policy updater. It does not initialize policy, mount HTTP or prune.
	AuditRetentionPolicyAdministration *AuditRetentionPolicyAdministrationConfiguration
	// AuditInvestigation selects direct protected point reads and chronological
	// lists. It mounts no HTTP routes.
	AuditInvestigation *AuditInvestigationConfiguration
	// HTTPAuditGet optionally exposes the selected native point read over HTTPS.
	HTTPAuditGet *HTTPAuditGetConfiguration
	// HTTPAuditList optionally exposes the selected native list over HTTPS.
	HTTPAuditList *HTTPAuditListConfiguration
	// HTTPAuditSearch optionally exposes the selected native indexed search over HTTPS.
	HTTPAuditSearch *HTTPAuditSearchConfiguration
	// HTTPAuditExport independently exposes selected native downloads on HTTPS.
	HTTPAuditExport *HTTPAuditExportConfiguration
	// HTTPAuditRetentionPolicyUpdate separately enables the selected direct
	// operator's canonical HTTPS route with shared administrative admission.
	HTTPAuditRetentionPolicyUpdate *HTTPAuditRetentionPolicyUpdateConfiguration
	// AuditRetentionDeletion opts in to the offline plan, confirm and delete
	// operator for expired audit records. It mounts no HTTP route.
	AuditRetentionDeletion *AuditRetentionDeletionConfiguration
	// AuditLegalHoldAdministration opts in to the direct Go legal-hold
	// operator. It mounts no HTTP route and prunes nothing.
	AuditLegalHoldAdministration *AuditLegalHoldAdministrationConfiguration
	// HTTPAuditLegalHold separately enables the selected operator's three
	// canonical HTTPS routes with shared administrative admission.
	HTTPAuditLegalHold *HTTPAuditLegalHoldConfiguration
	// PrivacyArchiveHoldAdministration selects the direct native privacy
	// administrator over a private local archive. It mounts no HTTP routes.
	PrivacyArchiveHoldAdministration *PrivacyArchiveHoldAdministrationConfiguration
	// HTTPPrivacyArchiveHold separately selects place and release routes over
	// the native archive hold owner and shared administrative quota.
	HTTPPrivacyArchiveHold *HTTPPrivacyArchiveHoldConfiguration
	// RetainPrivacyArchiveHoldHistory preserves installed archive migrations
	// when the direct administrator is disabled.
	RetainPrivacyArchiveHoldHistory bool
	// RetainPrivacyArchiveErasureHistory preserves the attempt journal and its
	// archive prerequisites when the direct erasure worker is disabled.
	RetainPrivacyArchiveErasureHistory bool
	// HTTPUserStatusAdministration independently mounts selected status routes.
	// Omission keeps the direct Go selection and does not expose HTTP writes.
	HTTPUserStatusAdministration *HTTPUserStatusAdministrationConfiguration
	// HTTPUserAnonymization separately opts into the keyed admission route.
	// The native selection alone mounts no HTTP operation.
	HTTPUserAnonymization *HTTPUserAnonymizationConfiguration
	// HTTPAdminSessionList opts into the same-tenant administrative read only.
	HTTPAdminSessionList *HTTPAdminSessionListConfiguration
	// AdminAuthorization opts into the administrative role set and permission
	// check owners over the platform authorization catalog; see
	// AdminAuthorizationConfiguration.
	AdminAuthorization *AdminAuthorizationConfiguration
	// HTTPAdminSessionRevoke opts into revoking one exact authorized session.
	HTTPAdminSessionRevoke *HTTPAdminSessionRevokeConfiguration
	// HTTPAdminSessionRevokeAll opts into session-only invalidation for one authorized user.
	HTTPAdminSessionRevokeAll *HTTPAdminSessionRevokeAllConfiguration
	// ProviderDiscovery selects only the public configured-provider list over
	// PostgreSQL DurableAdmission and HTTPRate. It cannot select sign-in.
	ProviderDiscovery *ProviderDiscoveryConfiguration
	// SocialOAuth selects native OIDC linking and optional existing-account
	// signin; HTTPSocialOAuth exposes only
	// explicitly selected routes and metadata over those actual native owners.
	SocialOAuth     *SocialOAuthConfiguration
	HTTPSocialOAuth *HTTPSocialOAuthConfiguration
	// OAuthFirstPassword independently selects reauthentication and first-
	// password creation from an original OAuth session. It mounts no route.
	OAuthFirstPassword *OAuthFirstPasswordConfiguration
	// AdminPasswordSet independently selects keyed non-forced administrative
	// replacement; its nested HTTP option controls only the canonical route.
	AdminPasswordSet *AdminPasswordSetConfiguration
	// PasswordCompromise selects the native operator owner of
	// identity.password.mark-compromised. It requires PasswordSignin and the
	// canonical link PasswordReset, the journey that restores a compromised
	// password; it mounts no route.
	PasswordCompromise *PasswordCompromiseConfiguration
	// HTTPAccountList independently selects the current browser user's linked accounts.
	HTTPAccountList *HTTPAccountListConfiguration
	// HTTPProfileUpdate independently selects protected browser profile updates.
	HTTPProfileUpdate *HTTPProfileUpdateConfiguration
	// OAuthProxyPreview selects native binding and completion on the preview
	// database; the nested HTTP selection is independent.
	OAuthProxyPreview *OAuthProxyPreviewConfiguration
	// OneTap selects one native Google sign-in profile. HTTPOneTap opts into
	// its exact Start and/or credential callback routes independently.
	OneTap     *OneTapConfiguration
	HTTPOneTap *HTTPOneTapConfiguration
	// EnterpriseOIDC selects native federation for one configured provider.
	// It defaults to linked members; provisioning requires explicit JIT policy.
	// HTTPEnterpriseOIDC independently opts into its browser start and callback.
	EnterpriseOIDC     *EnterpriseOIDCConfiguration
	HTTPEnterpriseOIDC *HTTPEnterpriseOIDCConfiguration
	// EnterpriseOAuth2 selects native linked-member OAuth2 without an ID token.
	// HTTPEnterpriseOAuth2 independently opts into that browser workflow.
	EnterpriseOAuth2     *EnterpriseOAuth2Configuration
	HTTPEnterpriseOAuth2 *HTTPEnterpriseOAuth2Configuration
	// EnterpriseSAML selects native managed linked-member SAML sign-in.
	// HTTPEnterpriseSAML independently opts into its exact browser routes.
	EnterpriseSAML     *EnterpriseSAMLConfiguration
	HTTPEnterpriseSAML *HTTPEnterpriseSAMLConfiguration
	// DirectorySync selects native directory administration and explicit
	// migration planning. HTTPDirectorySync independently exposes its controls.
	DirectorySync     *DirectorySyncConfiguration
	HTTPDirectorySync *HTTPDirectorySyncConfiguration
	// DirectoryProviderSourceAdoption selects direct Go adoption for an
	// already-enabled provider. Use the explicit phased constructor; no HTTP
	// route or automatic provider backfill is selected.
	DirectoryProviderSourceAdoption *DirectoryProviderSourceAdoptionConfiguration
	// SSOProviderUpdate selects disabled static OIDC/OAuth2 update custody and
	// its installed native histories without exposing an HTTP operation.
	SSOProviderUpdate *SSOProviderUpdateConfiguration
	// SSODomainVerification selects one installed provider's native initial DNS
	// challenge and keyed Organization proof composition, without HTTP routes.
	SSODomainVerification *SSODomainVerificationConfiguration
	// HTTPSSODomainVerification separately selects the two canonical operations.
	HTTPSSODomainVerification *HTTPSSODomainVerificationConfiguration
	// HTTPSSOProviderUpdate independently selects only the keyed update route.
	HTTPSSOProviderUpdate *HTTPSSOProviderUpdateConfiguration
	// SSOProviderCredentials selects native disabled static OIDC credential rotation.
	SSOProviderCredentials *SSOProviderCredentialsConfiguration
	// HTTPSSOProviderCredentials separately selects the keyed browser operation.
	HTTPSSOProviderCredentials *HTTPSSOProviderCredentialsConfiguration
	// SSOProviderDeletion selects native pending cascade admission. Its optional
	// Session profile adds only the exact original SP provider's Go continuation.
	SSOProviderDeletion *SSOProviderDeletionConfiguration
	// SSOProviderDeletionAudit separately selects the audit-only Go consumer.
	// It requires SSOProviderDeletion and does not settle the cascade.
	SSOProviderDeletionAudit *SSOProviderDeletionAuditConfiguration
	// SSOProviderDeletionOIDCCredential selects native never-enabled static OIDC
	// retirement and signed sso acknowledgement without completing the cascade.
	SSOProviderDeletionOIDCCredential *SSOProviderDeletionOIDCCredentialConfiguration
	// SSOProviderDeletionFinalization selects the Go-only native finalizer
	// once this graph selects all nine original proof owners.
	SSOProviderDeletionFinalization *SSOProviderDeletionFinalizationConfiguration
	// SSOProviderDeletionFinalizationHistory retains the terminal migration
	// ledger without leaving the finalizer selected.
	SSOProviderDeletionFinalizationHistory bool
	// SSOProviderDeletionOrganization opts into the Go-only organization
	// retirement and receipt application for an original pending deletion.
	SSOProviderDeletionOrganization *SSOProviderDeletionOrganizationConfiguration
	// SSOProviderDeletionSCIM selects only native scim settlement/application.
	SSOProviderDeletionSCIM *SSOProviderDeletionSCIMConfiguration
	// SSOProviderDeletionSCIMOrganization selects retained directory-grant
	// retirement and acknowledgement without selecting the core SCIM consumer.
	SSOProviderDeletionSCIMOrganization *SSOProviderDeletionSCIMOrganizationConfiguration
	// SSOProviderDeletionAuthorization opts into native authorization application
	// after the co-selected organization consumer has applied its exact proof.
	SSOProviderDeletionAuthorization *SSOProviderDeletionAuthorizationConfiguration
	// HTTPSSOProviderDeletion separately selects the browser admission route.
	HTTPSSOProviderDeletion *HTTPSSOProviderDeletionConfiguration
	// SSOProviderEnable selects native static OIDC or OAuth2 enablement for one
	// configured tenant and organization.
	SSOProviderEnable *SSOProviderEnableConfiguration
	// HTTPSSOProviderEnable separately selects the keyed browser route.
	HTTPSSOProviderEnable *HTTPSSOProviderEnableConfiguration
	// SSOProviderRegisterOIDC selects native static registration for one
	// configured organization without selecting activation or sign-in.
	SSOProviderRegisterOIDC *SSOProviderRegisterOIDCConfiguration
	// HTTPSSOProviderRegisterOIDC separately exposes the keyed browser route.
	HTTPSSOProviderRegisterOIDC *HTTPSSOProviderRegisterOIDCConfiguration
	// SSOProviderRegisterOAuth selects native static OAuth2 registration for
	// one configured organization without selecting activation or sign-in.
	SSOProviderRegisterOAuth *SSOProviderRegisterOAuthConfiguration
	// HTTPSSOProviderRegisterOAuth separately exposes the keyed browser route.
	HTTPSSOProviderRegisterOAuth *HTTPSSOProviderRegisterOAuthConfiguration
	// SSOProviderRegisterSAML selects disabled static provider registration
	// independently of enterprise SAML sign-in and signed metadata.
	SSOProviderRegisterSAML *SSOProviderRegisterSAMLConfiguration
	// HTTPSSOProviderRegisterSAML separately exposes the keyed browser route.
	HTTPSSOProviderRegisterSAML *HTTPSSOProviderRegisterSAMLConfiguration
	// SSOProviderDisable selects exact provider shutdown custody for the
	// configured protocol without exposing an HTTP operation.
	SSOProviderDisable *SSOProviderDisableConfiguration
	// HTTPSSOProviderDisable independently selects the browser repeat route.
	HTTPSSOProviderDisable *HTTPSSOProviderDisableConfiguration
	// SSOEnforcementUpdate selects native policy updates under the configured
	// required-SSO sign-in, organization, and recovery-readiness owners.
	SSOEnforcementUpdate *SSOEnforcementUpdateConfiguration
	// HTTPSSOEnforcementUpdate independently exposes the keyed browser route.
	HTTPSSOEnforcementUpdate *HTTPSSOEnforcementUpdateConfiguration
	// SSOBreakGlassIssue selects keyed grant issuance for a configured policy.
	SSOBreakGlassIssue *SSOBreakGlassIssueConfiguration
	// HTTPSSOBreakGlassIssue separately exposes issuance to trusted browsers.
	HTTPSSOBreakGlassIssue *HTTPSSOBreakGlassIssueConfiguration
	// SSOBreakGlassConsume selects the restricted native SSO recovery owner.
	SSOBreakGlassConsume *SSOBreakGlassConsumeConfiguration
	// HTTPSSOBreakGlassConsume selects scoped browser initiation and consumption.
	HTTPSSOBreakGlassConsume *HTTPSSOBreakGlassConsumeConfiguration
	// SSOProviderInventory selects safe native provider Get/List custody and
	// its installed histories without exposing an HTTP operation.
	SSOProviderInventory *SSOProviderInventoryConfiguration
	// HTTPSSOProviderInventory independently selects only provider Get/List.
	HTTPSSOProviderInventory *HTTPSSOProviderInventoryConfiguration
	// SCIMBulk selects the configured native SCIM executor and its two HTTPS
	// routes. Nil selects neither routes nor Bulk migration extensions.
	SCIMBulk *SCIMBulkConfiguration
	// SCIMDeletionHistory selects the staged native SCIM deletion histories
	// and upgrades every selected standalone managed SCIM User PATCH writer.
	// It enables no HTTP operation.
	SCIMDeletionHistory SCIMDeletionHistoryPhase
	// SCIMConnectionDeletionFinalization selects the trusted native operator
	// in the terminal history phase. Nil retains history without the operator.
	SCIMConnectionDeletionFinalization *SCIMConnectionDeletionFinalizationConfiguration
	// HTTPManagedSCIMRead opts into authenticated managed connection Get and/or
	// List. Nil does not select the managed migration or any managed routes.
	HTTPManagedSCIMRead *HTTPManagedSCIMReadConfiguration
	// HTTPManagedSCIMCreate explicitly selects bearer-only managed connection
	// creation over the existing primary graph. It does not select reads or Bulk.
	HTTPManagedSCIMCreate *HTTPManagedSCIMCreateConfiguration
	// HTTPManagedSCIMConnectionReconcile selects browser DryRun by default,
	// or one exact membership withdrawal through its explicit opt-in profile.
	HTTPManagedSCIMConnectionReconcile *HTTPManagedSCIMConnectionReconcileConfiguration
	// HTTPManagedSCIMUsersList opts into the managed-bearer SCIM User
	// collection without enabling any write or administrative route.
	HTTPManagedSCIMUsersList *HTTPManagedSCIMUsersListConfiguration
	// HTTPManagedSCIMUsersGet selects the canonical managed-bearer User GET
	// independently of List. If List is selected, a zero Get configuration
	// adopts that exact owner and protocol quota.
	HTTPManagedSCIMUsersGet *HTTPManagedSCIMUsersGetConfiguration
	// HTTPManagedSCIMUsersCreate selects canonical managed-bearer User POST.
	// If List or Get is selected, a zero Create configuration adopts the same
	// owner and protocol quota. Nil leaves User creation disabled.
	HTTPManagedSCIMUsersCreate *HTTPManagedSCIMUsersCreateConfiguration
	// HTTPManagedSCIMUsersDelete selects canonical managed-bearer User DELETE.
	// If List, Get or Create is selected, a zero Delete configuration adopts
	// the same owner and protocol quota. Nil leaves User deletion disabled.
	HTTPManagedSCIMUsersDelete *HTTPManagedSCIMUsersDeleteConfiguration
	// HTTPManagedSCIMUsersPatch selects conditional managed-bearer User PATCH.
	// If another User route is selected, a zero Patch configuration adopts its
	// exact native owner and quota. Nil leaves User PATCH disabled.
	HTTPManagedSCIMUsersPatch *HTTPManagedSCIMUsersPatchConfiguration
	// HTTPManagedSCIMUsersReplace selects conditional managed-bearer User PUT.
	// An existing User route supplies the same native owner and quota. Nil
	// leaves User replacement disabled.
	HTTPManagedSCIMUsersReplace *HTTPManagedSCIMUsersReplaceConfiguration
	// HTTPManagedSCIMUsersSearch opts into the managed-bearer SearchRequest
	// route only. Leave its configuration empty when another User route owns
	// the same native service and protocol quota.
	HTTPManagedSCIMUsersSearch *HTTPManagedSCIMUsersSearchConfiguration
	// HTTPManagedSCIMGroupsRead independently selects managed-bearer Group
	// Get and List. Nil leaves both disabled without affecting User routes.
	HTTPManagedSCIMGroupsRead *HTTPManagedSCIMGroupsReadConfiguration
	// HTTPManagedSCIMDiscovery opts into the Schema and ResourceType catalog.
	// Both managed User and Group collection reads must already be selected.
	HTTPManagedSCIMDiscovery bool
	// HTTPManagedSCIMServiceProviderConfig reports the capabilities of the
	// selected managed resource routes. It requires their shared native owner
	// and is mutually exclusive with SCIMBulk, which owns the same HTTPS route.
	HTTPManagedSCIMServiceProviderConfig bool
	// HTTPManagedSCIMGroupsSearch opts only into managed Group SearchRequest.
	// Nil leaves it disabled independently of Group Get/List.
	HTTPManagedSCIMGroupsSearch *HTTPManagedSCIMGroupsSearchConfiguration
	// HTTPManagedSCIMRootSearch opts into the mixed User and Group query over
	// one managed connection. Nil selects no mixed Search route.
	HTTPManagedSCIMRootSearch *HTTPManagedSCIMRootSearchConfiguration
	// HTTPManagedSCIMGroupsCreate independently selects managed-bearer Group
	// Create. Nil leaves POST disabled without affecting Group or User reads.
	HTTPManagedSCIMGroupsCreate *HTTPManagedSCIMGroupsCreateConfiguration
	// HTTPManagedSCIMGroupsReplace independently selects conditional Group PUT.
	// Nil leaves it disabled without affecting other Group or User operations.
	HTTPManagedSCIMGroupsReplace *HTTPManagedSCIMGroupsReplaceConfiguration
	// HTTPManagedSCIMGroupsPatch independently selects conditional Group PATCH.
	// Nil leaves it disabled without affecting other Group or User operations.
	HTTPManagedSCIMGroupsPatch *HTTPManagedSCIMGroupsPatchConfiguration
	// HTTPManagedSCIMGroupsDelete independently selects conditional Group DELETE.
	// Nil leaves Group deletion disabled without affecting other operations.
	HTTPManagedSCIMGroupsDelete *HTTPManagedSCIMGroupsDeleteConfiguration
	// HTTPManagedSCIMGroupBulk selects Group-only Bulk for the shared managed
	// bearer owner. It cannot coexist with the preprovisioned SCIMBulk route.
	HTTPManagedSCIMGroupBulk *HTTPManagedSCIMGroupBulkConfiguration
	// HTTPManagedSCIMGroupAndUserDeleteBulk selects managed Group operations and
	// acyclic User DELETE through the existing canonical Bulk route. It is
	// mutually exclusive with the Group-only and preprovisioned Bulk profiles.
	HTTPManagedSCIMGroupAndUserDeleteBulk *HTTPManagedSCIMGroupAndUserDeleteBulkConfiguration
	// HTTPManagedSCIMBulk opts into explicit acyclic User operations alongside
	// Groups. It is an alternative to the existing managed or configured Bulk
	// selectors, not a second route or source of authority.
	HTTPManagedSCIMBulk *HTTPManagedSCIMBulkConfiguration
	// HTTPManagedSCIMBulkWithUserReplace selects acyclic User PUT on the
	// existing managed Bulk route. Other User methods are independently
	// selected by Policy. This cannot coexist with another Bulk selector.
	HTTPManagedSCIMBulkWithUserReplace *HTTPManagedSCIMBulkConfiguration
	// HTTPManagedSCIMBulkWithUserMutations selects acyclic User PUT and PATCH
	// independently on the managed Bulk route. Select at most one Bulk profile.
	HTTPManagedSCIMBulkWithUserMutations *HTTPManagedSCIMBulkUserMutationsConfiguration
	// OAuthWorkload selects the configured machine-only native OAuth graph.
	// Nil preserves existing profiles; HTTP selection remains independent.
	OAuthWorkload *OAuthWorkloadConfiguration
	// HTTPOAuthWorkload opts into only the selected workload protocol routes.
	HTTPOAuthWorkload *HTTPOAuthWorkloadConfiguration
	// OAuthDevice selects the native device profile over the password-session graph.
	OAuthDevice *OAuthDeviceConfiguration
	// HTTPOAuthDevice opts into the device and token routes independently of storage.
	HTTPOAuthDevice *HTTPOAuthDeviceConfiguration
	// OAuthConfidentialOIDC selects the managed confidential issuer graph.
	OAuthConfidentialOIDC *OAuthConfidentialOIDCConfiguration
	// HTTPOAuthConfidentialOIDC independently selects the issuer's HTTPS routes.
	HTTPOAuthConfidentialOIDC *HTTPOAuthConfidentialOIDCConfiguration
	// OAuthPublicOIDC selects the minimal managed public browser issuer instead
	// of the confidential issuer. It does not expose any protocol route by itself.
	OAuthPublicOIDC *OAuthPublicOIDCConfiguration
	// HTTPOAuthPublicOIDC opts into the selected public issuer's HTTPS routes.
	HTTPOAuthPublicOIDC *HTTPOAuthPublicOIDCConfiguration
	// OAuthUserAPIKeyExchange selects the real modern USER key owner as an
	// opaque OAuth grant source. It does not expose protocol routes by itself.
	OAuthUserAPIKeyExchange *OAuthUserAPIKeyExchangeConfiguration
	// HTTPOAuthUserAPIKeyExchange opts into selected protocol routes.
	HTTPOAuthUserAPIKeyExchange *HTTPOAuthUserAPIKeyExchangeConfiguration
	// RetainOAuthUserAPIKeyExchangeHistorySchema keeps the original schema
	// visible to migration checks without selecting issue or verify operations.
	RetainOAuthUserAPIKeyExchangeHistorySchema string
	// OAuthOrganizationAPIKeyExchange selects the distinct native organization
	// key owner. The organization is fixed by configuration, not by requests.
	OAuthOrganizationAPIKeyExchange *OAuthOrganizationAPIKeyExchangeConfiguration
	// HTTPOAuthOrganizationAPIKeyExchange independently mounts selected routes.
	HTTPOAuthOrganizationAPIKeyExchange *HTTPOAuthOrganizationAPIKeyExchangeConfiguration
	// RetainOAuthOrganizationAPIKeyExchangeHistorySchema keeps the original
	// combined USER prefix and organization suffix when the owner is disabled.
	RetainOAuthOrganizationAPIKeyExchangeHistorySchema string
	// APIKey selects native modern issuance and optional legacy human-owned keys.
	APIKey *APIKeyConfiguration
	// HTTPAPIKey independently selects strict-bearer management routes.
	HTTPAPIKey *HTTPAPIKeyConfiguration
	// HTTPAPIKeyVerify independently selects modern unlimited verification.
	// It mounts no management routes and does not issue browser sessions.
	HTTPAPIKeyVerify bool
	// HTTPAPIKeyDeleteExpired selects only browser administrator expiry cleanup.
	HTTPAPIKeyDeleteExpired *HTTPAPIKeyDeleteExpiredConfiguration
	// Organization selects explicit verified-password bearer organization owners.
	Organization *OrganizationConfiguration
	// HTTPOrganization independently selects organization routes and metadata.
	HTTPOrganization *HTTPOrganizationConfiguration
	// Impersonation selects approved impersonation over the password/TOTP graph.
	Impersonation *ImpersonationConfiguration
	// HTTPImpersonation independently selects only HTTPS Start and self-Stop.
	HTTPImpersonation *HTTPImpersonationConfiguration
	// HTTPImpersonationDirect independently selects direct HTTPS Start and self-Stop.
	HTTPImpersonationDirect *HTTPImpersonationDirectConfiguration
	// HTTPImpersonationDenial independently selects HTTPS administrator Deny.
	HTTPImpersonationDenial *HTTPImpersonationDenialConfiguration
	// HTTPImpersonationQuorum independently selects the HTTPS quorum read.
	HTTPImpersonationQuorum *HTTPImpersonationQuorumConfiguration
	// HTTPImpersonationRevocation independently selects HTTPS administrator revoke.
	HTTPImpersonationRevocation *HTTPImpersonationRevocationConfiguration
	// HTTPImpersonationRequest independently selects HTTPS pending grant requests.
	HTTPImpersonationRequest *HTTPImpersonationRequestConfiguration
	// HTTPImpersonationApproval independently selects HTTPS distinct-reviewer approval.
	HTTPImpersonationApproval *HTTPImpersonationApprovalConfiguration
	// Passkey explicitly selects native existing-account passkey workflows.
	// Nil exposes no passkey handle, route or method; HTTP stays independent.
	Passkey *PasskeyConfiguration
	// HTTPPasskey opts into selected existing-account passkey HTTP operations.
	HTTPPasskey *HTTPPasskeyConfiguration
	Velocity    VelocityStoreConfiguration
	// DurableAdmission selects durable PostgreSQL-only risk admission. It is
	// mutually exclusive with Velocity and enables no HTTP feature by itself.
	DurableAdmission *DurableAdmissionConfiguration
	// OTP selects public Send and its mandatory delivery owner. Nil preserves
	// the recovery-only profile. No caller evaluator or domain store is accepted.
	OTP      *OTPSendConfiguration
	Delivery *DeliveryConfiguration
	// Migrations enables explicit operator Apply; nil keeps Check/Plan only.
	Migrations *MigrationApplyPolicy
	// HTTPRate selects the owned strong HTTP admission backend and its native
	// migration history. Nil leaves both disabled without changing legacy history.
	HTTPRate *HTTPRateConfiguration
	// HTTPPreAuth explicitly selects the original-flow route for NewServer.
	HTTPPreAuth *HTTPPreAuthConfiguration
	// HTTPEmailSignin explicitly selects email OTP Send/signin/recovery routes.
	HTTPEmailSignin *HTTPEmailSigninConfiguration
	// HTTPEmailOTPVerification independently selects authenticated email OTP.
	HTTPEmailOTPVerification *HTTPEmailOTPVerificationConfiguration
	// HTTPPhoneVerification selects only cookie enrollment/confirmation/recovery.
	HTTPPhoneVerification *HTTPPhoneVerificationConfiguration
	// PhoneSignup and HTTPPhoneSignup independently select the native owner and its browser routes.
	PhoneSignup     *PhoneSignupConfiguration
	HTTPPhoneSignup *HTTPPhoneSignupConfiguration
	// HTTPEmailOTPChange independently selects genuine-primary email OTP routes.
	HTTPEmailOTPChange *HTTPEmailOTPChangeConfiguration
	// PasswordReset selects native request/completion/recovery over this graph's
	// existing primary risk, delivery and session owners. Nil selects none.
	PasswordReset *PasswordResetConfiguration
	// EmailOTPReset selects the exact native sessionless email-code wrapper.
	// Keep it selected to retain its histories when disabling only HTTP.
	EmailOTPReset *EmailOTPResetConfiguration
	// HTTPEmailOTPReset independently mounts Send/reset/recover and its named
	// original browser; nil exposes no selected reset routes or metadata.
	HTTPEmailOTPReset *HTTPEmailOTPResetConfiguration
	// PhonePasswordReset independently selects the explicitly carrier-risk-
	// accepted SMS plus independent-TOTP recovery profile, not HTTP or signin.
	PhonePasswordReset *PhonePasswordResetConfiguration
	// HTTPPhonePasswordReset opts into its two routes and named recovery flow.
	HTTPPhonePasswordReset *HTTPPhonePasswordResetConfiguration
	// MagicLink selects native request and optional consumption/original flow,
	// not HTTP. It shares this graph's risk, delivery and primary authority.
	MagicLink *MagicLinkConfiguration
	// PasswordSignin selects native login/recovery using graph-owned counted
	// risk and the selected session base, without enabling any HTTP route.
	// The exact native SSO policy additionally requires cookie/TOTP recovery
	// and forbids combinations with other unguarded session issuers.
	PasswordSignin *PasswordSigninConfiguration
	// PasswordSignup selects native registration and confirmation, not HTTP.
	PasswordSignup *PasswordSignupConfiguration
	// OperationHooks runs application hooks on password signup and email OTP
	// send; see OperationHooksConfiguration.
	OperationHooks *OperationHooksConfiguration
	// FirstPassword independently selects genuine Email OTP step-up issuance
	// and keyed initial-password creation/recovery. Nil exposes no workflow or HTTP.
	FirstPassword *FirstPasswordConfiguration
	// Username independently selects native username owners; nil leaves all
	// username handles and migrations disabled without changing email profiles.
	Username *UsernameConfiguration
	// Phone selects native existing-account phone enrollment, not HTTP or login.
	Phone *PhoneConfiguration
	// PhoneRemoval independently selects authenticated self-removal and its
	// required old-number notice, not enrollment, login or HTTP.
	PhoneRemoval *PhoneRemovalConfiguration
	// PhoneChange independently selects verified-phone replacement and original
	// recovery. Enrollment, removal and HTTP are not silently enabled.
	PhoneChange *PhoneChangeConfiguration
	// HTTPPhoneChange selects replacement only, independently of enrollment.
	HTTPPhoneChange *HTTPPhoneChangeConfiguration
	// HTTPPhoneRemoval opts into cookie self-removal only, independently of
	// enrollment and the HTTP signin/password-verification selections.
	HTTPPhoneRemoval *HTTPPhoneRemovalConfiguration
	// PhoneSignin independently selects existing verified-phone/password login.
	// Enrollment and its HTTP routes are not dependencies of this selection.
	PhoneSignin *PhoneSigninConfiguration
	// HTTPPhoneSignin enables only phone/password signin and its bound original
	// pre-auth method; the native owner and shared browser admission are required.
	HTTPPhoneSignin *HTTPPasswordSigninConfiguration
	// PhoneOTPSignin independently selects verified-phone SMS-code login.
	PhoneOTPSignin *PhoneOTPSigninConfiguration
	// HTTPPhoneOTPSignin opts into SMS request/signin/recovery and its bound
	// original-flow method. Nil exposes no phone OTP route or metadata.
	HTTPPhoneOTPSignin *HTTPPhoneOTPSigninConfiguration
	// Session selects native primary reads and self-signout, not HTTP.
	Session *SessionConfiguration
	// PasswordVerification selects native reauthentication/proof recovery, not HTTP.
	PasswordVerification *PasswordVerificationConfiguration
	// UserAnonymization selects native admission and recovery; it exposes no HTTP routes.
	UserAnonymization *UserAnonymizationConfiguration
	// SelfDeletion selects native self-service deletion and, with its HTTP
	// selection, the request and confirm routes on the session feature.
	SelfDeletion *SelfDeletionConfiguration
	// Email selects native management and/or address queries without HTTP.
	Email *EmailConfiguration
	// HTTPEmailAddresses independently selects safe address reads, not mutations.
	HTTPEmailAddresses *HTTPEmailAddressesConfiguration
	// HTTPEmailRequests independently selects keyed request/confirmation routes.
	HTTPEmailRequests *HTTPEmailRequestsConfiguration
	// MFAEnrollment selects native first-factor enrollment management, not HTTP.
	MFAEnrollment *MFAEnrollmentConfiguration
	// MFAOTPEnrollment independently selects native OTP enrollment, not HTTP or login.
	MFAOTPEnrollment *MFAOTPEnrollmentConfiguration
	// HTTPMFAEnrollment independently selects native cookie enrollment HTTP.
	HTTPMFAEnrollment *HTTPMFAEnrollmentConfiguration
	// HTTPMFAActiveStepUp independently selects authenticated TOTP proof HTTP.
	HTTPMFAActiveStepUp *HTTPMFAActiveStepUpConfiguration
	// HTTPMFAOTPActiveStepUp independently selects the authenticated OTP
	// step-up arms of the OTP send and verify routes.
	HTTPMFAOTPActiveStepUp *HTTPMFAOTPActiveStepUpConfiguration
	// HTTPMFASecurityKeyStepUp independently selects the authenticated
	// security-key step-up arms of the assertion options and verify routes.
	HTTPMFASecurityKeyStepUp *HTTPMFASecurityKeyStepUpConfiguration
	// HTTPMFARecoveryRegeneration independently selects whole-set replacement HTTP.
	HTTPMFARecoveryRegeneration *HTTPMFARecoveryRegenerationConfiguration
	// HTTPMFATrustedDeviceRevoke independently exposes native self-revocation.
	HTTPMFATrustedDeviceRevoke *HTTPMFATrustedDeviceRevokeConfiguration
	// HTTPAdminMFARecoveryIssue separately exposes only native issuance after
	// committed reset and independently captured approval; nil keeps Go-only.
	HTTPAdminMFARecoveryIssue *HTTPAdminMFARecoveryIssueConfiguration
	// HTTPAdminMFAReset separately exposes only the native administrative
	// reset after independently captured approval; nil keeps Go-only.
	HTTPAdminMFAReset *HTTPAdminMFAResetConfiguration
	// HTTPMFAFactorUpdate independently selects native TOTP management HTTP,
	// and with SecurityKeyRemoval security-key removal, alone or beside it.
	HTTPMFAFactorUpdate *HTTPMFAFactorUpdateConfiguration
	// HTTPMFADisable independently selects native disable HTTP, never implicitly.
	HTTPMFADisable *HTTPMFADisableConfiguration
	// HTTPMFAList independently selects cookie-only safe factor metadata.
	HTTPMFAList *HTTPMFAListConfiguration
	// PasswordChange selects native keyed replacement over selected verification.
	PasswordChange *PasswordChangeConfiguration
	// HTTPPasswordVerification explicitly selects native reauthentication HTTP.
	HTTPPasswordVerification *HTTPPasswordProtectionConfiguration
	// HTTPPasswordChange independently selects native keyed replacement HTTP.
	HTTPPasswordChange *HTTPPasswordProtectionConfiguration
	// HTTPFirstPassword explicitly selects the keyed Email OTP bearer-only route.
	HTTPFirstPassword *HTTPFirstPasswordConfiguration
	// HTTPOAuthFirstPassword explicitly selects the original OAuth-cookie route.
	// It requires OAuthFirstPassword and cannot coexist with HTTPFirstPassword.
	HTTPOAuthFirstPassword *HTTPOAuthFirstPasswordConfiguration
	// HTTPSession explicitly selects native session read/self-signout routes.
	HTTPSession *HTTPSessionConfiguration
	// HTTPPasswordReset independently selects request/completion routes. Native
	// reset, strict HTTP rate and the original browser-device issuer are required.
	HTTPPasswordReset *HTTPPasswordResetConfiguration
	// HTTPPasswordSignin explicitly selects browser login and its named original
	// flow method. Native signin/PreAuth, rate and device owners are required.
	HTTPPasswordSignin *HTTPPasswordSigninConfiguration
	// HTTPPasswordSignup explicitly selects browser signup, not confirmation.
	HTTPPasswordSignup *HTTPPasswordSignupConfiguration
	// HTTPUsername independently selects native username routes and flow methods.
	HTTPUsername *HTTPUsernameConfiguration
	// HTTPRegistrationVerification explicitly selects confirmation, not signup.
	HTTPRegistrationVerification *HTTPRegistrationVerificationConfiguration
	// HTTPMagicLink independently selects native magic-link routes and the named
	// original-flow method, requiring real strict rate and signed device custody.
	HTTPMagicLink *HTTPMagicLinkConfiguration
	// HTTPMagicLinkSessionRefresh additionally admits single-factor magic-link
	// sessions on the existing cookie refresh route. It needs HTTPSession.Refresh
	// and the matching native magic-link consumer, and does not admit MFA.
	HTTPMagicLinkSessionRefresh bool
	// HTTPEmailOTPSessionRefresh additionally admits single-factor verified-email
	// OTP sessions on the existing cookie refresh route. It needs the matching
	// native email OTP issuer; phone and secondary-factor OTP remain excluded.
	HTTPEmailOTPSessionRefresh bool
	// HTTPPasskeySessionRefresh additionally admits identified single-factor UV
	// passkey sessions on the existing cookie refresh route. It requires the
	// retained graph's actual common-session passkey reader and native issuer;
	// MFA, organization and credential-continuation sessions remain excluded.
	HTTPPasskeySessionRefresh bool
	// HTTPMFA explicitly selects native TOTP completion transport, not other MFA
	// routes. Original pre-auth/device, TOTP and strict rate owners are required.
	HTTPMFA *HTTPMFAConfiguration
	// Anonymous selects native unprivileged guest owners, not HTTP.
	Anonymous *AnonymousConfiguration
	// HTTPAnonymous independently opts into selected guest routes and read.
	HTTPAnonymous *HTTPAnonymousConfiguration
}

// VelocityStoreConfiguration selects one primary/native recovery pair. Native
// owns namespace, replay secret, policy, key history and transport configuration;
// the primary uses those exact values rather than separately selected custody.
// Tenants is a unique allowlist of 1..128 deployment scopes. Schema must satisfy
// the PostgreSQL adapter. PrimaryTimeout is positive and at most one minute.
// LeaseDuration is positive, microsecond-representable and at most one minute.
// RecoveryTimeout is positive and less than LeaseDuration. Batch is 1..1000
// (reference default 100); MaxRecords is 1..100000. Bounds are explicit: zero
// never silently enables defaults, retries or a healthy initial state.
type VelocityStoreConfiguration struct {
	// PublicationLifecycle explicitly selects canonical native publication with
	// trusted worker attribution. Omission preserves legacy confirmation.
	PublicationLifecycle *VelocityPublicationLifecycleConfiguration
	// RetainPublicationLifecycleHistory preserves the installed independent
	// histories without enabling canonical publication at runtime.
	RetainPublicationLifecycleHistory bool
	// RetainReplayCompletionHistory preserves the installed replay-completion
	// history without recording completions at runtime. It requires
	// RetainPublicationLifecycleHistory or a selected publication lifecycle.
	RetainReplayCompletionHistory bool
	// RetainUnavailableLifecycleHistory preserves the installed epoch
	// withdrawal history without emitting withdrawals at runtime. It requires
	// RetainPublicationLifecycleHistory or a selected publication lifecycle.
	RetainUnavailableLifecycleHistory bool
	Native                            riskvalkey.VelocityRecoveryConfig
	Schema                            string
	Tenants                           []string
	PrimaryTimeout                    time.Duration
	LeaseDuration                     time.Duration
	RecoveryTimeout                   time.Duration
	Batch                             int
	MaxRecords                        int
}

// StoreSet is sealed deployment composition. Copies share one lifetime and
// immutable configuration. RecoverVelocity is concurrent-safe across tenants;
// concurrent same-tenant attempts fail rather than queue unbounded work. The
// caller owns Close. Zero grants no authority and can be safely closed.
type StoreSet struct{ state *storeState }

type storeState struct {
	pool                   *database.Pool
	mu                     sync.Mutex
	closed                 bool
	active                 int
	drained                chan struct{}
	lifetime               context.Context
	cancel                 context.CancelFunc
	tenants                map[string]*tenantRecovery
	native                 riskvalkey.VelocityRecovery
	primary                riskpostgres.VelocityRecovery
	journal                riskpostgres.VelocityJournal
	durableStore           riskpostgres.DurableCounterStore
	nativeVerifier         risk.VelocityNativeVerifier
	velocityPublication    *velocityPublicationLifecycleState
	config                 VelocityStoreConfiguration
	policy                 risk.Policy
	keys                   []risk.CounterDigestKey
	features               *featureState
	migrations             *MigrationApplyPolicy
	httpRate               *httpRateState
	durable                bool
	productionProxyHistory []migrationHistory
	proxyPreviewAuthority  *oauthpg.ProviderAuthority
	proxyPreviewRetirement *oauthpg.ProxyRetirementAuthority
	proxyMaintenance       OAuthProxyMaintenanceSchema
}

type tenantRecovery struct {
	busy     bool
	previous risk.VelocityLease
	counter  risk.CounterStore
	health   *velocityHealth
}

// ComposeStores validates/copies deployment configuration without network IO,
// migrations or goroutines. It creates exactly one native custody graph and
// configures the concrete primary adapter with that graph's paired authorities.
// It does not enable traffic: RecoverVelocity must establish real covered
// journal history and native-confirmed activation. Invalid input is redacted.
func ComposeStores(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{})
}

// ComposeStoresWithPhoneOTPSessionRefresh additionally admits single-factor
// verified-phone OTP sessions on the existing cookie refresh route. It needs
// the native PhoneOTPSignin owner and HTTPSession.Refresh. It does not expose a
// new route or admit email OTP, MFA, or other phone authentication methods.
// Like ComposeStores, this performs no migrations or network I/O.
func ComposeStoresWithPhoneOTPSessionRefresh(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.PhoneOTPSignin == nil || c.Session == nil || c.HTTPSession == nil || c.HTTPSession.Refresh == nil || c.OTP == nil || c.OTP.Signin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_session_refresh"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{sessionRefresh: phoneOTPSessionRefreshProfile})
}

// ComposeStoresWithPasswordSecurityKeySessionRefresh admits original
// password/security-key sessions on the existing cookie refresh route, for a
// graph whose password MFA uses security keys. It needs PasswordSignin's MFA
// owner, SecurityKeys.Completion and HTTPSession.Refresh. The confirmed factor
// row and account factor generation are fenced in the rotation Work. Other
// additional refresh profiles cannot be selected with this constructor. It
// performs no migrations or I/O.
func ComposeStoresWithPasswordSecurityKeySessionRefresh(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.Session == nil || c.HTTPSession == nil || c.HTTPSession.Refresh == nil ||
		c.PasswordSignin == nil || c.PasswordSignin.MFA == nil || c.SecurityKeys == nil || c.SecurityKeys.Completion == nil ||
		c.HTTPMagicLinkSessionRefresh || c.HTTPEmailOTPSessionRefresh || c.HTTPPasskeySessionRefresh {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_session_refresh"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{sessionRefresh: passwordSecurityKeySessionRefreshProfile})
}

// ComposeStoresWithPasswordTOTPSessionRefresh admits original password/TOTP
// sessions on the existing cookie refresh route. It needs PasswordSignin's
// native TOTP owner and HTTPSession.Refresh. Other additional refresh profiles
// cannot be selected with this constructor. It performs no migrations or I/O.
func ComposeStoresWithPasswordTOTPSessionRefresh(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.Session == nil || c.HTTPSession == nil || c.HTTPSession.Refresh == nil ||
		c.PasswordSignin == nil || c.PasswordSignin.MFA == nil || c.PasswordSignin.TOTP == nil ||
		c.HTTPMagicLinkSessionRefresh || c.HTTPEmailOTPSessionRefresh || c.HTTPPasskeySessionRefresh {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_session_refresh"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{sessionRefresh: passwordTOTPSessionRefreshProfile})
}

// ComposeStoresWithOAuthProxyPreviewProviderAuthority selects live provider
// checks for an explicitly configured OAuthProxyPreview. The reader must use a
// separate pool from the preview transaction pool and read the shared primary.
// For the in-process Start bridge, pass the same reader to the production owner.
// Like ComposeStores, this function performs no migrations or network I/O.
func ComposeStoresWithOAuthProxyPreviewProviderAuthority(c StoreConfiguration, d ReferenceDependencies, a *oauthpg.ProviderAuthority) (StoreSet, error) {
	if c.OAuthProxyPreview == nil || a == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_proxy_preview"}
	}
	return composeStores(c, d, a, nil, 0, referenceWorkflowProfiles{})
}

// ComposeStoresWithOAuthProxyPreviewRetirement selects live preview authority
// and the explicit preview retirement migration suffix. Borrow the same
// trusted production audit reader as the production retirement owner. This
// adds no HTTP route, migration I/O, or production write authority.
func ComposeStoresWithOAuthProxyPreviewRetirement(c StoreConfiguration, d ReferenceDependencies, a *oauthpg.ProviderAuthority, retirement *oauthpg.ProxyRetirementAuthority) (StoreSet, error) {
	if c.OAuthProxyPreview == nil || a == nil || retirement == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_proxy_preview_retirement"}
	}
	return composeStores(c, d, a, retirement, 0, referenceWorkflowProfiles{})
}

// ComposeStoresWithOAuthProxyPreviewMaintenance selects the fenced preview
// writer and its explicit schema phase. Construction changes neither schema
// nor traffic. Apply expansion before sending work to the fenced writer.
func ComposeStoresWithOAuthProxyPreviewMaintenance(c StoreConfiguration, d ReferenceDependencies, a *oauthpg.ProviderAuthority, phase OAuthProxyMaintenanceSchema) (StoreSet, error) {
	if c.OAuthProxyPreview == nil || a == nil || !phase.valid() {
		return StoreSet{}, invalidOAuthProxyMaintenance()
	}
	return composeStores(c, d, a, nil, phase, referenceWorkflowProfiles{})
}

type referenceWorkflowProfiles struct {
	otpSigninCaptcha                        *OTPSigninCaptchaConfiguration
	otpSendCaptcha                          *OTPSendCaptchaConfiguration
	ssoProviderCredentialsOAuth2            bool
	ssoProviderCredentialsSAMLTrustedOrigin identityhttp.Origin
	managedSCIMTokenRevokeCookieOrigins     []identityhttp.Origin

	mfaReplacementOutputCleanup        *MFAReplacementOutputCleanupConfiguration
	totpProvisioningOutputCleanup      *TOTPProvisioningOutputCleanupConfiguration
	totpStepUpOutputCleanup            *TOTPStepUpOutputCleanupConfiguration
	totpAbortedEnrollmentOutputCleanup *TOTPAbortedEnrollmentOutputCleanupConfiguration
	trustedDeviceOutputCleanup         *TrustedDeviceOutputCleanupConfiguration
	mfaOTPInputCleanup                 *MFAOTPInputCleanupConfiguration

	resetCaptcha                      *PasswordResetCaptchaConfiguration
	magicLinkCaptcha                  *MagicLinkRequestCaptchaConfiguration
	anonymousSigninCaptcha            *AnonymousSigninCaptchaConfiguration
	signinCaptcha                     *PasswordSigninCaptchaConfiguration
	passkeySigninCaptcha              *PasskeySigninCaptchaConfiguration
	phoneSigninCaptcha                *PasswordSigninCaptchaConfiguration
	usernameSigninCaptcha             *PasswordSigninCaptchaConfiguration
	usernameSignupCaptcha             *PasswordSignupCaptchaConfiguration
	organizationMFAReads              *OrganizationMFAReadConfiguration
	organizationMFAReadProfile        organizationMFAReadProfile
	organizationMFAInvitations        bool
	organizationCookieReads           *OrganizationCookieReadConfiguration
	oidcLogout                        *OAuthConfidentialOIDCLogoutConfiguration
	oidcPairwise                      *oidc.SubjectPolicyConfig
	oidcEmail                         bool
	oidcPublicEmail                   bool
	oidcAuthorizationPrelogin         *oauthserverpg.AuthorizationPreloginConfig
	oidcProfile                       *oauthserverpg.ProfileUserInfoConfig
	oidcPhone                         bool
	oidcClientReads                   bool
	oidcClientCreate                  *OAuthOIDCClientCreateConfiguration
	oidcClientMutations               *OAuthOIDCClientMutationsConfiguration
	oidcClientRotation                bool
	oidcAuthenticatedPublicClientRead bool
	oauthServerDiscovery              bool
	oauthResourceVerification         *OAuthResourceVerificationConfiguration
	oidcConsentReads                  bool
	oidcConsentDelete                 bool
	oidcConsentUpdate                 bool
	oidcPublicSilent                  time.Duration
	oidcPublicFresh                   bool
	oidcAccountSelection              bool
	oidcSelectedImmediateFreshness    bool
	oidcSelectedMaximumAge            bool
	oidcPairwiseAccountSelection      bool
	oidcHumanExchangeClientNamespace  string
	oauthDynamicRegistration          *OAuthDynamicRegistrationConfiguration
	oauthSessionAccess                *OAuthSessionAccessConfiguration
	oauthSessionAccessMembership      *OAuthMembershipSessionAccessConfiguration
	sessionRefresh                    sessionRefreshProfile
	directoryRoleInventory            DirectoryRoleInventorySchema

	directoryMemberInventory        DirectoryMemberInventorySchema
	directoryProviderSourceAdoption DirectoryRoleInventorySchema
	directoryUserPreview            DirectoryUserPreviewSchema
}

func composeStores(c StoreConfiguration, d ReferenceDependencies, proxyAuthority *oauthpg.ProviderAuthority,
	proxyRetirement *oauthpg.ProxyRetirementAuthority, maintenance OAuthProxyMaintenanceSchema, profiles referenceWorkflowProfiles) (StoreSet, error) {
	if err := validateRequiredSSOSelection(c); err != nil {
		return StoreSet{}, err
	}
	if c.DirectoryProviderSourceAdoption != nil && !profiles.directoryProviderSourceAdoption.valid() {
		return StoreSet{}, invalidDirectoryRoleInventorySource()
	}
	if c.SSOProviderDeletion != nil && (profiles.directoryProviderSourceAdoption == DirectoryRoleInventoryExpand ||
		profiles.directoryRoleInventory == DirectoryRoleInventoryExpand ||
		DirectoryRoleInventorySchema(profiles.directoryMemberInventory) == DirectoryRoleInventoryExpand) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_sso_provider_deletion_schema"}
	}
	if c.OAuthProxyPreview != nil && (c.SocialOAuth == nil || c.SocialOAuth.Signin == nil || c.OTP == nil || c.OAuthWorkload != nil || c.ProviderDiscovery != nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_proxy_preview"}
	}
	if c.SCIMBulk != nil && (c.HTTPRate == nil || c.Organization == nil || c.OTP == nil ||
		c.SCIMBulk.Native.GlobalAuthorityID != c.OTP.Store.GlobalAuthorityID ||
		c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_scim_bulk"}
	}
	if c.HTTPManagedSCIMRead != nil && (c.HTTPRate == nil || c.Organization == nil || c.Session == nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_managed_scim_read"}
	}
	if c.HTTPManagedSCIMCreate != nil && (c.HTTPRate == nil || c.Organization == nil || c.Session == nil || c.OTP == nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_managed_scim_create"}
	}
	if err := validateManagedSCIMUsers(c); err != nil {
		return StoreSet{}, err
	}
	if err := validateSCIMDeletionSelection(c); err != nil {
		return StoreSet{}, err
	}
	if c.HTTPOAuthDevice != nil && c.OAuthDevice == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_device"}
	}
	if c.HTTPOAuthConfidentialOIDC != nil && (c.OAuthConfidentialOIDC == nil || c.HTTPRate == nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_oauth_confidential_oidc"}
	}
	if c.HTTPOAuthPublicOIDC != nil && (c.OAuthPublicOIDC == nil || c.HTTPRate == nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_oauth_public_oidc"}
	}
	if c.OAuthPublicOIDC != nil && c.OAuthConfidentialOIDC != nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc"}
	}
	if c.OAuthConfidentialOIDC != nil && (c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.OAuthDevice != nil ||
		c.OAuthUserAPIKeyExchange != nil || c.Passkey != nil && c.Passkey.Standalone != nil ||
		c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignin == nil || c.DurableAdmission == nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc"}
	}
	if c.OAuthPublicOIDC != nil && (c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.OAuthDevice != nil ||
		c.OAuthUserAPIKeyExchange != nil || c.Passkey != nil && c.Passkey.Standalone != nil ||
		c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignin == nil || c.DurableAdmission == nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc"}
	}
	if c.APIKey != nil && (c.OTP == nil || c.Session == nil || c.PasswordSignin == nil) || c.HTTPAPIKey != nil && (c.APIKey == nil || c.HTTPRate == nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_api_key"}
	}
	if err := validateAPIKeyVerifySelection(c); err != nil {
		return StoreSet{}, err
	}
	if err := validateAPIKeyDeleteExpiredSelection(c); err != nil {
		return StoreSet{}, err
	}
	if c.Organization != nil && (c.OTP == nil || c.Session == nil || c.PasswordSignin == nil) || c.HTTPOrganization != nil && c.Organization == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_organization"}
	}
	originalCounterPolicy := c.Velocity.Native.Policy
	if c.DurableAdmission != nil {
		originalCounterPolicy = c.DurableAdmission.Policy
	}
	var err error
	if profiles.otpSigninCaptcha != nil {
		c, err = selectOTPSigninCaptchaRisk(c)
		if err != nil {
			return StoreSet{}, err
		}
	}
	if profiles.otpSendCaptcha != nil {
		c, err = selectOTPSendCaptchaRisk(c)
		if err != nil {
			return StoreSet{}, err
		}
	}
	c, err = selectPhoneOTPSigninCaptchaRisk(c)
	if err != nil {
		return StoreSet{}, err
	}
	c, err = selectPasswordSignupCaptchaRisk(c)
	if err != nil {
		return StoreSet{}, err
	}
	if profiles.usernameSignupCaptcha != nil {
		c, err = selectUsernameSignupCaptchaRisk(c)
		if err != nil {
			return StoreSet{}, err
		}
	}
	if profiles.resetCaptcha != nil {
		c, err = selectPasswordResetCaptchaRisk(c)
		if err != nil {
			return StoreSet{}, err
		}
	}
	if profiles.magicLinkCaptcha != nil {
		c, err = selectMagicLinkCaptchaRisk(c)
		if err != nil {
			return StoreSet{}, err
		}
	}
	if profiles.signinCaptcha != nil {
		c, err = selectPasswordSigninCaptchaRisk(c)
		if err != nil {
			return StoreSet{}, err
		}
	}
	if profiles.phoneSigninCaptcha != nil {
		c, err = selectPhoneSigninCaptchaRisk(c)
		if err != nil {
			return StoreSet{}, err
		}
	}
	if profiles.usernameSigninCaptcha != nil {
		c, err = selectUsernameSigninCaptchaRisk(c)
		if err != nil {
			return StoreSet{}, err
		}
	}
	if profiles.anonymousSigninCaptcha != nil {
		c, err = selectAnonymousSigninCaptchaRisk(c, originalCounterPolicy)
		if err != nil {
			return StoreSet{}, err
		}
	}
	if profiles.passkeySigninCaptcha != nil {
		c, err = selectPasskeySigninCaptchaRisk(c, originalCounterPolicy)
		if err != nil {
			return StoreSet{}, err
		}
	}
	migrationPolicy, err := copyMigrationApplyPolicy(c.Migrations)
	if err != nil {
		return StoreSet{}, err
	}
	httpRate, err := composeHTTPRate(c.HTTPRate, d.PostgreSQL)
	if err != nil {
		return StoreSet{}, err
	}
	publicationProfile, err := newVelocityPublicationLifecycle(c)
	if err != nil {
		return StoreSet{}, err
	}
	if c.DurableAdmission != nil {
		return composeDurableAdmission(c, d, migrationPolicy, httpRate, proxyAuthority, proxyRetirement, maintenance, profiles)
	}
	v := c.Velocity
	if len(v.Tenants) < 1 || len(v.Tenants) > 128 || v.Batch < 1 || v.Batch > 1000 || v.MaxRecords < 1 || v.MaxRecords > 100000 || v.RecoveryTimeout <= 0 || v.RecoveryTimeout >= v.LeaseDuration {
		return StoreSet{}, risk.ErrInvalidPolicy
	}
	tenants := make(map[string]*tenantRecovery, len(v.Tenants))
	for _, tenant := range v.Tenants {
		if len(tenant) < 1 || len(tenant) > 128 || tenants[tenant] != nil {
			return StoreSet{}, risk.ErrInvalidPolicy
		}
		// Both concrete adapters require printable ASCII without spaces. Fail
		// composition now instead of retaining an unusable deployment scope.
		for i := range len(tenant) {
			if tenant[i] < '!' || tenant[i] > '~' {
				return StoreSet{}, risk.ErrInvalidPolicy
			}
		}
		tenants[tenant] = &tenantRecovery{}
	}
	journal, err := riskpostgres.NewVelocityJournal(riskpostgres.VelocityJournalConfig{Pool: d.PostgreSQL, Schema: v.Schema, Namespace: v.Native.Namespace, JournalKey: v.Native.ReplaySecret, Policy: v.Native.Policy, Keys: v.Native.Keys, Timeout: v.PrimaryTimeout})
	if err != nil {
		return StoreSet{}, err
	}
	native, err := riskvalkey.NewVelocityRecovery(v.Native)
	if err != nil {
		return StoreSet{}, err
	}
	issuer, verifier, err := native.PrimaryAuthorities()
	if err != nil {
		return StoreSet{}, err
	}
	primary, err := riskpostgres.NewVelocityRecovery(riskpostgres.VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: v.LeaseDuration, JournalIssuer: issuer, NativeVerifier: verifier})
	if err != nil {
		return StoreSet{}, err
	}
	lifetime, cancel := context.WithCancel(context.Background())
	drained := make(chan struct{})
	close(drained)
	// Resource owners already copied the sensitive configuration. Retain only
	// traversal bounds; no caller TLS objects, secret slices or tenant slices.
	retained := VelocityStoreConfiguration{Schema: v.Schema, Batch: v.Batch, MaxRecords: v.MaxRecords, RecoveryTimeout: v.RecoveryTimeout, PrimaryTimeout: v.PrimaryTimeout, RetainPublicationLifecycleHistory: v.RetainPublicationLifecycleHistory, RetainReplayCompletionHistory: v.RetainReplayCompletionHistory, RetainUnavailableLifecycleHistory: v.RetainUnavailableLifecycleHistory}
	state := &storeState{pool: d.PostgreSQL, drained: drained, lifetime: lifetime, cancel: cancel, tenants: tenants, native: native, primary: primary, journal: journal, nativeVerifier: verifier, velocityPublication: publicationProfile, config: retained, policy: v.Native.Policy, keys: slices.Clone(v.Native.Keys), migrations: migrationPolicy, httpRate: httpRate, proxyPreviewAuthority: proxyAuthority, proxyPreviewRetirement: proxyRetirement, proxyMaintenance: maintenance}
	if err := state.composeSelectedFeatureStores(c, d, profiles); err != nil {
		cancel()
		return StoreSet{}, err
	}
	return StoreSet{state: state}, nil
}

// RecoverVelocity performs one explicit bounded recovery, never background
// retry or an implicit debit. It starts a fresh primary-owned generation and
// restores original authenticated terminal history from zero. Unknown/pending
// history, lost acknowledgements, incomplete coverage, concurrent ownership or
// exhausted budgets return no store. Empty fresh storage is unavailable for a
// genuine full hour of journal coverage; no timestamp is backdated here.
// Success returns the exact activated pair's CounterStore, whose later calls
// recheck primary/native eligibility without resetting original expiry. There
// is no healthy-lease renewal. After expiry another explicit recovery is needed.
// A newly composed owner cannot adopt a predecessor's opaque native marker;
// cross-process reconciliation remains unimplemented and fails closed.
func (s StoreSet) RecoverVelocity(ctx context.Context, tenant string) (store risk.CounterStore, err error) {
	if ctx == nil || s.state == nil {
		return nil, risk.ErrInvalidVelocityRecovery
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state := s.state
	if state.durable {
		return nil, risk.ErrInvalidVelocityRecovery
	}
	state.mu.Lock()
	t := state.tenants[tenant]
	if state.closed || t == nil || t.busy {
		state.mu.Unlock()
		return nil, identity.UnavailableError{}
	}
	if state.active == 0 {
		state.drained = make(chan struct{})
	}
	state.active++
	t.busy = true
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		t.busy = false
		state.active--
		if state.active == 0 {
			close(state.drained)
		}
		state.mu.Unlock()
	}()
	// Refuse a mismatched endpoint before recovery touches the native owner:
	// its first operation against the wrong topology would retire it for good.
	// The refusal leaves any installed activation in place; shutdown cancels it.
	probe, stopProbe := context.WithCancel(ctx)
	stopProbeLifetime := context.AfterFunc(state.lifetime, stopProbe)
	err = state.native.CheckTopology(probe)
	stopProbeLifetime()
	stopProbe()
	if err != nil {
		return nil, err
	}
	state.mu.Lock()
	// A new recovery generation may fence the old owner even when it fails.
	// Never fall back to a previously installed activation after that attempt.
	t.counter = nil
	t.health = nil
	state.mu.Unlock()
	bounded, cancel := context.WithTimeout(ctx, state.config.RecoveryTimeout)
	var health *velocityHealth
	stop := context.AfterFunc(state.lifetime, cancel)
	defer func() {
		// Primary adapters redact SQL errors. The composition owns the outer
		// lifetime and must preserve its cancellation/deadline, not expose an
		// unavailable substitute or a store activated after shutdown.
		store, err = state.finishVelocityRecovery(bounded, t, store, health, err)
		stop()
		cancel()
	}()
	if state.velocityPublication != nil {
		if err := s.requireVelocityPublicationMigrations(bounded); err != nil {
			return nil, err
		}
	}
	var boot [16]byte
	if _, err := rand.Read(boot[:]); err != nil || boot == [16]byte{} {
		return nil, identity.UnavailableError{}
	}
	lease, err := state.acquireVelocity(bounded, tenant, boot)
	if err != nil {
		return nil, err
	}
	owned, err := state.primary.OwnedLease(bounded, lease)
	if err != nil {
		return nil, err
	}
	previous := t.previous
	// Preserve attempted fence custody even on ambiguous native ACK. A later
	// explicit generation must never pretend this attempt did not happen.
	t.previous = owned
	if err := state.native.Fence(bounded, owned, previous); err != nil {
		return nil, err
	}
	cursor, err := state.primary.ResumeApplied(bounded, lease)
	if err != nil {
		return nil, err
	}
	count := 0
	for {
		page, err := state.primary.ReadPage(bounded, lease, cursor, state.config.Batch)
		if err != nil {
			return nil, err
		}
		records := page.Records()
		if len(records) > state.config.MaxRecords-count {
			return nil, identity.UnavailableError{}
		}
		for _, record := range records {
			history, err := state.primary.OwnedHistory(bounded, lease, owned, record)
			if err != nil {
				return nil, err
			}
			ack, err := state.native.Restore(bounded, owned, history)
			if err != nil {
				return nil, err
			}
			if err := state.recordVelocityReplay(bounded, lease, owned, ack); err != nil {
				return nil, err
			}
			count++
		}
		cursor = page.Next()
		if len(records) == 0 {
			break
		}
	}
	cut, err := state.prepareVelocityClosure(bounded, lease)
	if err != nil {
		return nil, err
	}
	exported, err := state.primary.OwnedClosure(bounded, lease, owned, cut)
	if err != nil {
		return nil, err
	}
	publication, err := state.native.Publish(bounded, owned, exported)
	if err != nil {
		return nil, err
	}
	if err := state.confirmVelocityPublication(bounded, lease, owned, cut, exported, publication); err != nil {
		return nil, err
	}
	confirmation, err := state.primary.OwnedConfirmation(bounded, lease, owned, cut, exported, publication)
	if err != nil {
		return nil, err
	}
	nativeConfirmation, err := state.native.Confirm(bounded, owned, exported, publication, confirmation)
	if err != nil {
		return nil, err
	}
	healthy, err := state.primary.Activate(bounded, lease, owned, cut, exported, publication, confirmation, nativeConfirmation)
	if err != nil {
		return nil, err
	}
	journal, err := state.primary.OwnedJournal(bounded, healthy)
	if err != nil {
		return nil, err
	}
	store, err = state.native.OwnedCounterStore(bounded, journal)
	if err == nil {
		// Capture the inferred opaque journal without exporting its internal
		// type or accepting a caller-supplied checker. Its original custody and
		// native transport remain the same ones used by this counter owner.
		health = &velocityHealth{
			check: func(ctx context.Context) error { return state.native.CheckCurrent(ctx, journal) },
			recoverPending: func(ctx context.Context, command risk.CounterCommand) (risk.CounterResult, error) {
				return state.native.RecoverPendingCounter(ctx, journal, command)
			},
			checkpoint: func(ctx context.Context, cascade identity.CascadeID) (riskvalkey.GlobalCompromiseCheckpoint, error) {
				return state.native.CheckpointGlobalCompromise(ctx, journal, cascade)
			},
		}
	}
	return store, err
}

// finishVelocityRecovery publishes the returned handle and deferred routing
// together at one lifetime-checked synchronization point, before busy clears.
func (s *storeState) finishVelocityRecovery(ctx context.Context, t *tenantRecovery, store risk.CounterStore, health *velocityHealth, err error) (risk.CounterStore, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t.counter = nil
	t.health = nil
	if lifetimeErr := ctx.Err(); lifetimeErr != nil {
		return nil, lifetimeErr
	}
	if s.closed {
		return nil, identity.UnavailableError{}
	}
	if err != nil {
		return nil, err
	}
	if store == nil || health == nil || health.check == nil {
		return nil, identity.UnavailableError{}
	}
	t.counter = store
	t.health = health
	return store, nil
}

// Close permanently denies new recovery, cancels active primary/native work,
// closes owned native connections and joins recovery within ctx. It never
// closes the caller's pool. A timeout leaves closure permanent; repeat Close
// may finish waiting. No lock spans IO or waiting. Nil ctx is invalid.
func (s StoreSet) Close(ctx context.Context) error {
	if ctx == nil {
		return risk.ErrInvalidVelocityRecovery
	}
	if s.state == nil {
		return nil
	}
	state := s.state
	state.mu.Lock()
	state.closed = true
	state.cancel()
	var sessionCache *sessionCacheState
	var apiKeyCache *apiKeyValkeyState
	var investigation *auditInvestigation
	if state.features != nil && state.features.session != nil {
		sessionCache = state.features.session.cache
	}
	if state.features != nil {
		if owner := state.features.apiKey; owner != nil {
			apiKeyCache = owner.valkey
		}
		investigation = state.features.auditInvestigation
		state.features.oauthSessionAccess.close()
		state.features.oauthConfidentialOIDC.closeHTTPRates()
		state.features.sessionTransfer.close()
		state.features.sessionBearerIssuance.close()
		state.features.providerDiscovery.close()
		state.features.httpAPIKey.close()
		state.features.directorySync.close()
		state.features.ssoProviderUpdate.close()
		state.features.ssoDomainVerification.close()
		state.features.httpSSOProviderCredentials.close()
		state.features.httpSSOProviderDeletion.close()
		state.features.ssoProviderEnable.close()
		state.features.ssoProviderRegisterOIDC.close()
		state.features.ssoProviderRegisterOAuth.close()
		state.features.ssoProviderRegisterSAML.close()
		state.features.ssoProviderDisable.close()
		state.features.ssoEnforcementUpdate.close()
		state.features.ssoBreakGlassIssue.close()
		state.features.httpSSOBreakGlassConsume.close()
		state.features.ssoProviderInventory.close()
		state.features.httpOrganization.close()
		state.features.httpOrganizationMFAReads.close()
		state.features.httpOrganizationCookieReads.close()
		state.features.httpManagedSCIMRead.close()
		state.features.httpManagedSCIMCreate.close()
		state.features.httpManagedSCIMConnectionReconcile.close()
		state.features.impersonation.close()
		state.features.userStatusAdministration.closeHTTP()
		state.features.userAnonymization.closeHTTP()
		state.features.archiveHoldHTTP.close()
		state.features.auditExportHTTP.close()
		state.features.auditSearchHTTP.close()
		state.features.auditListHTTP.close()
		state.features.auditGetHTTP.close()
		state.features.auditPolicyHTTP.close()
		state.features.auditLegalHoldHTTP.close()
		state.features.httpAdminMFARecoveryIssue.close()
		state.features.httpAdminMFAReset.close()
		state.features.adminSessionList.close()
		state.features.adminAuthorization.close()
		state.features.adminSessionRevokeAll.close()
		state.features.adminPasswordSet.close()
		state.features.adminSessionRevoke.close()
		state.features.apiKeyDeleteExpired.close()
	}
	if state.features != nil && state.features.httpAnonymous != nil {
		state.features.httpAnonymous.close()
	}
	if state.httpRate != nil {
		_ = state.httpRate.limiter.Close()
	}
	if state.features != nil && state.features.httpPasswordReset != nil {
		state.features.httpPasswordReset.close()
	}
	if state.features != nil && state.features.httpRegistrationVerification != nil {
		_ = state.features.httpRegistrationVerification.rate.Close()
	}
	if state.features != nil && state.features.httpSession != nil {
		state.features.httpSession.close()
	}
	if state.features != nil && state.features.httpMFAList != nil && state.features.httpMFAList.owned {
		_ = state.features.httpMFAList.rate.Close()
	}
	if state.features != nil && state.features.httpEmailAddresses != nil && state.features.httpEmailAddresses.owned {
		_ = state.features.httpEmailAddresses.rate.Close()
	}
	if state.features != nil {
		state.features.httpLocalePreferences.close()
	}
	if state.features != nil && state.features.httpEmailSignin != nil {
		state.features.httpEmailSignin.close()
	}
	if state.features != nil && state.features.httpEmailRequests != nil {
		state.features.httpEmailRequests.close()
	}
	if state.features != nil && state.features.httpEmailOTPVerification != nil {
		_ = state.features.httpEmailOTPVerification.rate.Close()
	}
	if state.features != nil && state.features.httpPhoneVerification != nil {
		_ = state.features.httpPhoneVerification.rate.Close()
	}
	if state.features != nil && state.features.httpPhoneSignup != nil {
		state.features.httpPhoneSignup.close()
	}
	if state.features != nil && state.features.httpPhoneRemoval != nil {
		_ = state.features.httpPhoneRemoval.rate.Close()
	}
	if state.features != nil && state.features.httpPhoneChange != nil {
		state.features.httpPhoneChange.close()
	}
	if state.features != nil && state.features.httpPhonePasswordReset != nil {
		state.features.httpPhonePasswordReset.close()
	}
	if state.features != nil && state.features.httpEmailOTPReset != nil {
		state.features.httpEmailOTPReset.close()
	}
	if state.features != nil && state.features.httpEmailOTPChange != nil {
		state.features.httpEmailOTPChange.close()
	}
	if state.features != nil && state.features.httpPasswordVerification != nil {
		_ = state.features.httpPasswordVerification.rate.Close()
	}
	if state.features != nil && state.features.httpPasswordChange != nil {
		_ = state.features.httpPasswordChange.rate.Close()
	}
	if state.features != nil {
		state.features.httpFirstPassword.close()
	}
	if state.features != nil && state.features.socialOAuth != nil && state.features.socialOAuth.unlinkHTTP != nil {
		_ = state.features.socialOAuth.unlinkHTTP.config.Rate.Close()
	}
	if state.features != nil && state.features.httpUsername != nil {
		state.features.httpUsername.close()
	}
	if state.features != nil && state.features.httpPasskey != nil {
		state.features.httpPasskey.close()
	}
	if state.features != nil && state.features.httpMagicLink != nil && state.features.httpMagicLink.rate != nil {
		_ = state.features.httpMagicLink.rate.Close()
	}
	if state.features != nil && state.features.httpMFA != nil {
		_ = state.features.httpMFA.rate.Close()
	}
	if state.features != nil && state.features.httpMFAActiveStepUp != nil {
		_ = state.features.httpMFAActiveStepUp.rate.Close()
	}
	if state.features != nil && state.features.httpMFAOTPActiveStepUp != nil {
		_ = state.features.httpMFAOTPActiveStepUp.rate.Close()
	}
	if state.features != nil && state.features.httpMFARecoveryRegeneration != nil {
		_ = state.features.httpMFARecoveryRegeneration.rate.Close()
	}
	if state.features != nil && state.features.httpMFATrustedDeviceRevoke != nil {
		_ = state.features.httpMFATrustedDeviceRevoke.rate.Close()
	}
	if state.features != nil && state.features.httpMFAFactorUpdate != nil {
		_ = state.features.httpMFAFactorUpdate.rate.Close()
	}
	if state.features != nil && state.features.httpMFADisable != nil {
		_ = state.features.httpMFADisable.rate.Close()
	}
	if state.features != nil {
		state.features.securityKeyEnrollment.close()
	}
	if state.features != nil && state.features.httpMFAEnrollment != nil {
		_ = state.features.httpMFAEnrollment.rate.Close()
		if state.features.httpMFAEnrollment.verifyRate != nil {
			_ = state.features.httpMFAEnrollment.verifyRate.Close()
		}
	}
	drained := state.drained
	state.mu.Unlock()
	if !state.durable {
		if err := state.native.Close(ctx); err != nil {
			return err
		}
	}
	select {
	case <-drained:
		// The graph has canceled and joined every cache operation, including
		// initialization. Closing its idle transport owner cannot outwait ctx.
		sessionCache.close()
		apiKeyCache.close()
		investigation.close()
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (StoreConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.StoreConfiguration(redacted)")
}
func (VelocityStoreConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.VelocityStoreConfiguration(redacted)")
}
func (ReferenceDependencies) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ReferenceDependencies(redacted)")
}
func (StoreSet) Format(s fmt.State, _ rune)             { _, _ = io.WriteString(s, "reference.StoreSet(redacted)") }
func (StoreConfiguration) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (StoreConfiguration) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (VelocityStoreConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (VelocityStoreConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (ReferenceDependencies) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (ReferenceDependencies) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (StoreSet) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (StoreSet) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
