package reference

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	magicpg "github.com/faustbrian/go-identity/magiclink/postgres"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	passkeypg "github.com/faustbrian/go-passkey/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// OTPSendConfiguration selects the native public Send workflow. It has the
// same bounds and retained-key obligations as otp/postgres.SendConfig, except
// risk, templates and delivery custody are owned once by this graph. Risk uses
// Velocity's exact policy/key history, real wall time and the native router.
// ConfigurationID versions the retained admission semantics; change it when
// those semantics change. RiskTimeout/AuditTimeout are 1ms..5s, with audit
// inside risk and risk inside Timeout. Only velocity-only profiles are supported
// in this development composition; no missing source gets an allow-all default.
type OTPSendConfiguration struct {
	// BootstrapTenantIDs is the explicit immutable 0..256-entry directory set.
	// Empty bootstraps no tenants and grants no tenant authority. It is never
	// inferred from velocity scopes or users. Retain it after migration apply;
	// later onboarding uses the owning lifecycle APIs, not edited migrations.
	BootstrapTenantIDs            []identity.TenantID
	Store                         otppg.ContributorConfig
	Codec                         otppg.AttemptCodecConfig
	Session                       *otppg.SessionAdmissionConfig
	Coordinator                   kernel.CoordinatorConfig
	RequestKeys                   kernel.RequestKeyConfig
	Policy                        otp.AttemptPolicy
	TemplateID                    string
	TemplateVersion               uint32
	LocaleChain                   []string
	ProviderVersion               uint64
	PolicyID                      string
	PolicyVersion                 uint64
	PreAuthAction                 string
	IntentKey, IdentifierKey      [32]byte
	Timeout                       time.Duration
	RiskTimeout, AuditTimeout     time.Duration
	RiskPolicyID, ConfigurationID string
	RiskKeys                      []risk.EvidenceKey
	// Signin explicitly enables the native single-factor consuming workflow.
	// Nil exposes Send only. Supply current admission/query policy, independent
	// session/CSRF keys and the matching deployment authority namespace. The
	// selected session namespace may share the pre-auth or authenticated store.
	// Additional-factor policy must deny until the MFA profile is composed.
	// HTTPEmailSignin additionally selects native known-empty generation fencing
	// even if the supplied native config retains policy-only compatibility mode.
	Signin *otppg.SigninConfig
	// PreAuth explicitly enables original flow initiation. Nil preserves the
	// existing externally initiated Send profile without exposing an issuer.
	PreAuth *OTPPreAuthConfiguration
}

// DeliveryConfiguration owns delivery custody, retained policies and templates
// once for OTP and its real delivery workers. StateTracking is mandatory.
// Native receipt/cancellation/reconciliation selections retain their adapter
// semantics; this slice exposes processing, not their complete operator APIs.
// Reconciliation providers may opt into the native ordinary notification retry
// profile; see DELIVERY_NOTIFICATION_RETRY.md for the coordinated migration and
// owner-upgrade requirements. Do not select credential delivery for this retry.
// Authorization is the exact existing service in OTP.RequestKeys.Policy.
// Workers share the strictest retained SenderConcurrency ceiling, acquired
// before claiming. Supply a dedicated sender instance for this graph; sharing
// it with unrelated graphs or direct callers requires external capacity control.
type DeliveryConfiguration struct {
	Enqueue   deliverypg.EnqueueConfig
	Templates []delivery.Template
}

// featureState is immutable after construction except the fields explicitly
// protected by storeState.mu. Startup and all requests share StoreSet's lifetime.
type featureState struct {
	// lifecycleComposition is the set of lifecycle consumers this graph
	// composes; Initialize records it in the composition ledger.
	lifecycleComposition               *userAnonymizationComposition
	adminMFAReset                      *adminMFAResetState
	adminMFARecoveryIssue              *adminMFARecoveryIssueState
	httpAdminMFARecoveryIssue          *adminMFARecoveryIssueHTTPState
	httpAdminMFAReset                  *adminMFAResetHTTPState
	retainAdminMFAResetHistory         bool
	canonicalLifecycleOutboxHistory    bool
	retainAdminMFARecoveryIssueHistory bool
	// retainResetDeclarations selects the retained reset completion
	// declarations and their migration histories.
	retainResetDeclarations bool
	securityKeys            bool
	// otpFactorStorage is the OTP half of the shared FactorProfiles selection.
	otpFactorStorage                   bool
	scimDeletionHistory                SCIMDeletionHistoryPhase
	scimConnectionDeletionFinalization *scimConnectionDeletionFinalizationState

	localePreferences             *localePreferenceState
	retainLocalePreferenceHistory bool
	globalAuthorityAdvance        *kernel.GlobalAuthorityAdvanceService
	// oneTapGlobalContract is the identity/oauth/onetap contract the composed
	// global advance froze; zero unless both the advance and One Tap compose.
	oneTapGlobalContract                kernel.StatusConsumerContract
	retainGlobalAuthorityAdvanceHistory bool
	retainGlobalConsumerShapeHistory    bool

	sessionTransfer                       *sessionTransferState
	sessionBearerIssuance                 *sessionBearerIssuanceState
	providerDiscovery                     *providerDiscoveryState
	socialOAuth                           *socialOAuthState
	oauthFirstPassword                    *oauthFirstPasswordState
	httpAccountList                       *accountListHTTPState
	httpProfileUpdate                     *profileUpdateHTTPState
	oauthProxyPreview                     *oauthProxyPreviewState
	oneTap                                *oneTapState
	enterpriseOIDC                        *enterpriseOIDCState
	enterpriseOAuth2                      *enterpriseOAuth2State
	enterpriseSAML                        *enterpriseSAMLState
	directorySync                         *directorySyncState
	directoryProviderSourceAdoption       *directoryProviderSourceAdoptionState
	directoryProviderSourceAdoptionSchema DirectoryRoleInventorySchema
	directoryUserPreviewSchema            DirectoryUserPreviewSchema
	ssoProviderUpdate                     *ssoProviderUpdateState
	ssoDomainVerification                 *ssoDomainVerificationState
	ssoProviderCredentials                *ssoProviderCredentialsState
	httpSSOProviderCredentials            *httpSSOProviderCredentialsState
	ssoProviderDeletion                   *ssoProviderDeletionState
	ssoProviderDeletionSession            *ssoProviderDeletionSessionState
	ssoProviderDeletionSessionCache       *ssoProviderDeletionSessionCacheState
	ssoProviderDeletionAuthorizationCache *ssoProviderDeletionAuthorizationCacheState
	ssoDeletionAuthorizationCacheHistory  bool
	ssoDeletionCacheHistory               bool
	ssoProviderDeletionAudit              *ssoProviderDeletionAuditState
	ssoProviderDeletionOIDCCredential     *ssoProviderDeletionOIDCCredentialState
	ssoProviderDeletionFinalization       *ssoProviderDeletionFinalizationState
	ssoDeletionFinalizationHistory        bool
	ssoProviderDeletionOrganization       *ssoProviderDeletionOrganizationState
	ssoProviderDeletionSCIM               *ssoProviderDeletionSCIMState
	ssoProviderDeletionSCIMOrganization   *ssoProviderDeletionSCIMOrganizationState
	ssoProviderDeletionAuthorization      *ssoProviderDeletionAuthorizationState
	httpSSOProviderDeletion               *httpSSOProviderDeletionState
	ssoProviderDisable                    *ssoProviderDisableState
	ssoProviderEnable                     *ssoProviderEnableState
	ssoProviderRegisterOIDC               *ssoProviderRegisterOIDCState
	ssoProviderRegisterOAuth              *ssoProviderRegisterOIDCState
	ssoProviderRegisterSAML               *ssoProviderRegisterSAMLState
	ssoEnforcementUpdate                  *ssoEnforcementUpdateState
	ssoBreakGlassIssue                    *ssoBreakGlassIssueState
	ssoBreakGlassConsume                  *ssoBreakGlassConsumeState
	httpSSOBreakGlassConsume              *httpSSOBreakGlassConsumeState
	ssoProviderInventory                  *ssoProviderInventoryState
	scimBulk                              *scimBulkState
	httpManagedSCIMRead                   *managedSCIMReadState
	httpManagedSCIMCreate                 *managedSCIMCreateState
	httpManagedSCIMConnectionReconcile    *managedSCIMConnectionReconcileState
	httpManagedSCIMUsers                  *managedSCIMUsersState
	oauthWorkload                         *oauthWorkloadState
	oauthUserAPIKeyHistorySchema          string
	oauthUserAPIKey                       *oauthUserAPIKeyExchangeState
	oauthDevice                           *oauthDeviceState
	oauthConfidentialOIDC                 *oauthConfidentialOIDCState
	oauthSessionAccess                    *oauthSessionAccessState
	apiKey                                *apiKeyState
	apiKeyDeleteExpired                   *apiKeyDeleteExpiredState
	httpAPIKey                            *apiKeyHTTPState
	httpAPIKeyVerify                      bool
	organization                          *organizationState
	httpOrganization                      *organizationHTTPState
	httpOrganizationMFAReads              *organizationMFAReadHTTPState
	httpOrganizationCookieReads           *organizationCookieReadHTTPState
	impersonation                         *impersonationState
	userStatusAdministration              *userStatusAdministrationState
	auditRetentionPolicyAdmin             *sessionpg.AuditRetentionPolicyAdministrator
	auditPolicyHTTP                       *auditRetentionPolicyHTTPState
	auditLegalHoldAdmin                   *sessionpg.AuditLegalHoldAdministrator
	auditRetentionDeletion                *auditRetentionDeletionState
	auditLegalHoldHTTP                    *auditLegalHoldHTTPState
	auditGetHTTP                          *auditReadHTTPState
	auditListHTTP                         *auditReadHTTPState
	auditSearchHTTP                       *auditReadHTTPState
	auditExportHTTP                       *auditExportHTTPState
	auditInvestigation                    *auditInvestigation
	privacyArchiveHold                    *privacyArchiveHoldOwners
	archiveHoldHTTP                       *privacyArchiveHoldHTTPState
	archiveHoldHistory                    bool
	archiveErasureHistory                 bool
	adminSessionList                      *adminSessionListState
	adminSessionRevoke                    *adminSessionRevokeState
	adminAuthorization                    *adminAuthorizationState
	adminSessionRevokeAll                 *adminSessionRevokeAllState
	adminPasswordSet                      *adminPasswordSetState
	passwordCompromise                    *passwordCompromiseState
	passkey                               *passkeyState
	anonymous                             *anonymousState
	httpAnonymous                         *anonymousHTTPState
	migrations                            featureMigrationConfig
	otp                                   *otppg.SendService
	signin                                *otppg.SigninService
	otpSigninCaptcha                      bool
	otpSendCaptcha                        bool
	reset                                 *passwordpg.ResetService
	magicRequest                          *magicpg.RequestService
	magicLinkCaptcha                      bool
	magicConsume                          *magicpg.ConsumeService
	magicTOTP                             *magicLinkTOTPService
	passwordTOTP                          *magicLinkTOTPService
	passwordTrustedDeviceUse              *passwordTrustedDeviceUseService
	passwordRecovery                      *magicLinkTOTPService
	passwordOTP                           *PasswordOTPLoginCompletionService
	magicPreauth                          *session.PreAuthIssuer
	httpMagicLink                         *magicLinkHTTPState
	httpMFA                               *mfaHTTPState
	httpMFAEnrollment                     *mfaEnrollmentHTTPState
	httpMFAActiveStepUp                   *mfaActiveStepUpHTTPState
	httpMFAOTPActiveStepUp                *mfaOTPActiveStepUpHTTPState
	httpMFASecurityKeyStepUp              *mfaSecurityKeyStepUpHTTPState
	httpMFARecoveryRegeneration           *mfaRecoveryRegenerationHTTPState
	httpMFATrustedDeviceRevoke            *mfaTrustedDeviceRevokeHTTPState
	httpMFAFactorUpdate                   *mfaFactorUpdateHTTPState
	httpMFADisable                        *mfaDisableHTTPState
	httpMFAList                           *mfaListHTTPState
	httpEmailAddresses                    *emailAddressesHTTPState
	httpLocalePreferences                 *localePreferencesHTTPState
	httpEmailRequests                     *emailRequestsHTTPState
	httpEmailOTPVerification              *emailOTPVerificationHTTPState
	httpPhoneVerification                 *emailOTPVerificationHTTPState
	phoneSignup                           *phoneSignupState
	httpPhoneSignup                       *phoneSignupHTTPState
	httpEmailOTPChange                    *emailOTPChangeHTTPState
	passwordSignin                        *passwordpg.SigninService
	passwordSignup                        *passwordpg.SignupService
	firstPassword                         *firstPasswordState
	username                              *usernameState
	phone                                 *phoneState
	phoneRemoval                          *phoneRemovalState
	phoneChange                           *phoneChangeState
	phonePasswordReset                    *phonePasswordResetState
	emailOTPReset                         *emailOTPResetState
	httpEmailOTPReset                     *emailOTPResetHTTPState
	httpPhonePasswordReset                *phonePasswordResetHTTPState
	httpPhoneRemoval                      *phoneRemovalHTTPState
	httpPhoneChange                       *phoneChangeHTTPState
	phoneSignin                           *phoneSigninState
	phoneOTPSignin                        *phoneOTPSigninState
	httpPhoneOTPSignin                    *phoneOTPSigninHTTPState
	httpPhoneSignin                       *passwordSigninHTTPState
	httpUsername                          *usernameHTTPState
	httpPasskey                           *passkeyHTTPState
	registrationConfirmation              *passwordpg.EmailVerificationRouter
	verificationSignin                    *passwordpg.VerificationSigninService
	verificationSigninMFA                 bool
	verificationSessionLineage            VerificationSessionLineage
	verificationTOTP                      *magicLinkTOTPService
	session                               *sessionState
	passwordVerification                  *passwordVerificationState
	userAnonymization                     *userAnonymizationState
	userAnonymizationOTP                  *userAnonymizationOTPState
	// otpConsumers lists every composed OTP consuming owner as it enters the
	// graph, with its anonymization recoverer or nil.
	otpConsumers                       []otpConsumerRegistration
	selfDeletion                       *selfDeletionState
	email                              *emailState
	mfaEnrollment                      *mfaEnrollmentState
	securityKeyEnrollment              *securityKeyEnrollmentState
	securityKeyAssertion               mfa.SecurityKeyAssertionService
	securityKeyStepUp                  *mfapg.SecurityKeyActiveStepUpService
	securityKeyRemoval                 *mfapg.SecurityKeyFactorUpdateService
	retainSecurityKeyRemovalHistory    bool
	securityKeyDisable                 *mfapg.SecurityKeyDisableService
	retainSecurityKeyDisableHistory    bool
	securityKeyCompletion              *passwordpg.SecurityKeyCompletionService
	retainSecurityKeyEnrollmentHistory bool
	retainSecurityKeyStepUpHistory     bool
	mfaOTPEnrollment                   *mfaOTPEnrollmentState
	mfaListing                         *mfa.ListService
	passwordChange                     *passwordChangeState
	httpPasswordVerification           *passwordVerificationHTTPState
	httpPasswordChange                 *passwordChangeHTTPState
	httpFirstPassword                  *firstPasswordHTTPState
	httpSession                        *sessionHTTPState
	signupPreauth                      *session.PreAuthIssuer
	passwordPreauth                    *session.PreAuthIssuer
	preauth                            *session.PreAuthIssuer
	delivery                           *deliverypg.EnqueueService
	sender                             delivery.Sender
	timeout                            time.Duration
	provider                           uint64
	deliveryWorkers                    []*deliverypg.Worker
	deliverySlots                      chan struct{}
	authorize                          authorization.Service
	httpPreAuth                        *preAuthHTTPState
	httpEmailSignin                    *emailSigninHTTPState
	httpPasswordReset                  *passwordResetHTTPState
	resetCaptcha                       bool
	signinCaptcha                      bool
	httpPasswordSignin                 *passwordSigninHTTPState
	httpPasswordSignup                 *passwordSignupHTTPState
	httpRegistrationVerification       *registrationVerificationHTTPState
	// mu-protected graph progression and startup state.
	providers, workers, composed, initializing, ready bool

	oauthOrganizationAPIKeyHistorySchema string
	oauthOrganizationAPIKey              *oauthOrganizationAPIKeyExchangeState
}

func (s *storeState) composeFeatureStores(c StoreConfiguration, d ReferenceDependencies) error {
	return s.composeSelectedFeatureStores(c, d, referenceWorkflowProfiles{})
}

func (s *storeState) composeSelectedFeatureStores(c StoreConfiguration, d ReferenceDependencies, profiles referenceWorkflowProfiles) error {
	if err := requireConsistentCounterKeys(c); err != nil {
		return err
	}
	if err := validateFirstPasswordSelection(c); err != nil {
		return err
	}
	if err := c.OperationHooks.validate(c); err != nil {
		return err
	}
	if c.LocalePreferenceReadOnly != nil && (c.ProviderDiscovery != nil || c.OAuthWorkload != nil ||
		c.Passkey != nil && c.Passkey.Standalone != nil || c.OTP == nil || c.Delivery == nil) {
		return identity.InvalidInputError{Field: "reference_locale_preference_read_only"}
	}
	resetCaptcha := profiles.resetCaptcha
	magicLinkCaptcha := profiles.magicLinkCaptcha
	signinCaptcha := profiles.signinCaptcha
	phoneSigninCaptcha := profiles.phoneSigninCaptcha
	usernameSigninCaptcha := profiles.usernameSigninCaptcha
	usernameSignupCaptcha := profiles.usernameSignupCaptcha
	oauthUserAPIKeySchema, err := selectedOAuthUserAPIKeyExchangeSchema(c)
	if err != nil {
		return err
	}
	oauthOrganizationAPIKeySchema, err := selectedOAuthOrganizationAPIKeyExchangeSchema(c)
	if err != nil {
		return err
	}
	if err := validateAccountListHTTPSelection(c); err != nil {
		return err
	}
	if err := validateGlobalAuthorityAdvanceSelection(c); err != nil {
		return err
	}
	if err := validateUserStatusAdministrationSelection(c); err != nil {
		return err
	}
	if err := validateAuditRetentionPolicyAdministrationSelection(c); err != nil {
		return err
	}
	if err := validateAuditRetentionPolicyHTTPSelection(c); err != nil {
		return err
	}
	if err := validateAuditLegalHoldAdministrationSelection(c); err != nil {
		return err
	}
	if err := validateAuditRetentionDeletionSelection(c); err != nil {
		return err
	}
	if err := validateAuditLegalHoldHTTPSelection(c); err != nil {
		return err
	}
	if c.HTTPAuditGet != nil && (c.AuditInvestigation == nil || c.Session == nil || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_audit_get"}
	}
	if c.HTTPAuditList != nil && (c.AuditInvestigation == nil || c.Session == nil || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_audit_list"}
	}
	if c.HTTPAuditSearch != nil && (c.AuditInvestigation == nil || c.Session == nil || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_audit_search"}
	}
	if c.HTTPAuditExport != nil && (c.AuditInvestigation == nil || c.AuditInvestigation.Export == nil || c.Session == nil || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_audit_export"}
	}
	if err := validatePrivacyArchiveHoldAdministrationSelection(c); err != nil {
		return err
	}
	if c.HTTPPrivacyArchiveHold != nil && (c.PrivacyArchiveHoldAdministration == nil || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_privacy_archive_hold"}
	}
	if err := validateAdminSessionListSelection(c); err != nil {
		return err
	}
	if err := validateAdminMFAResetSelection(c); err != nil {
		return err
	}
	if err := validateAdminMFARecoveryIssueSelection(c, c.AdminMFARecoveryIssue); err != nil {
		return err
	}
	if err := validateAdminAuthorizationSelection(c); err != nil {
		return err
	}
	if err := validateAdminSessionRevokeSelection(c); err != nil {
		return err
	}
	if err := validateAdminSessionRevokeAllSelection(c); err != nil {
		return err
	}
	if err := validateAdminPasswordSetSelection(c); err != nil {
		return err
	}
	if err := validatePasswordCompromiseSelection(c); err != nil {
		return err
	}
	if err := validateUserAnonymizationSelection(c); err != nil {
		return err
	}
	if err := validateImpersonationSelection(c); err != nil {
		return err
	}
	if err := validateOneTapSelection(c); err != nil {
		return err
	}
	if c.HTTPPasskeySessionRefresh && (c.Session == nil || !c.Session.Passkey || c.HTTPSession == nil || c.HTTPSession.Refresh == nil || c.Passkey == nil || c.Passkey.Standalone != nil || c.PasswordSignin == nil) {
		return identity.InvalidInputError{Field: "reference_http_session_refresh"}
	}
	if err := validateSSOProviderUpdateSelection(c); err != nil {
		return err
	}
	if err := validateSSODomainVerificationSelection(c); err != nil {
		return err
	}
	if err := validateSSOProviderCredentialsSelection(c); err != nil {
		return err
	}
	if err := validateHTTPSSOProviderCredentialsSelection(c); err != nil {
		return err
	}
	if err := validateSSOProviderDeletionSelection(c, c.SSOProviderDeletion); err != nil {
		return err
	}
	if err := validateHTTPSSOProviderDeletionSelection(c); err != nil {
		return err
	}
	if err := validateSSOProviderDisableSelection(c); err != nil {
		return err
	}
	if err := validateSSOProviderEnableSelection(c); err != nil {
		return err
	}
	if err := validateSSOProviderRegisterOIDCSelection(c); err != nil {
		return err
	}
	if err := validateSSOProviderRegisterOAuthSelection(c); err != nil {
		return err
	}
	if err := validateSSOProviderRegisterSAMLSelection(c); err != nil {
		return err
	}
	if err := validateSSOEnforcementUpdateSelection(c); err != nil {
		return err
	}
	if err := validateSSOBreakGlassIssueSelection(c); err != nil {
		return err
	}
	if err := validateSSOBreakGlassConsumeSelection(c); err != nil {
		return err
	}
	if err := validateHTTPSSOBreakGlassConsumeSelection(c); err != nil {
		return err
	}
	if err := validateSSOProviderInventorySelection(c); err != nil {
		return err
	}
	if c.ProviderDiscovery != nil {
		owner, err := composeProviderDiscovery(c, s.httpRate)
		if err != nil {
			return err
		}
		s.features = &featureState{providerDiscovery: owner, timeout: owner.duration, authorize: owner.authorize}
		return nil
	}
	if c.HTTPDirectorySync != nil && c.DirectorySync == nil || c.DirectorySync != nil && (c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil) {
		return identity.InvalidInputError{Field: "reference_directory_sync"}
	}
	if c.OAuthDevice != nil && (c.OAuthWorkload != nil || c.HTTPOAuthWorkload != nil || c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignin == nil || c.DurableAdmission == nil) {
		return identity.InvalidInputError{Field: "reference_oauth_device"}
	}
	if err := validateEnterpriseOIDCSelection(c); err != nil {
		return err
	}
	if err := validateEnterpriseOAuth2Selection(c); err != nil {
		return err
	}
	if err := validateEnterpriseSAMLSelection(c); err != nil {
		return err
	}
	if c.OAuthWorkload != nil {
		return s.composeOAuthWorkloads(c, d)
	}
	if c.HTTPOAuthWorkload != nil {
		return identity.InvalidInputError{Field: "reference_http_oauth_workload"}
	}
	if c.Passkey != nil && c.Passkey.Standalone != nil {
		return s.composeStandalonePasskeys(c, d)
	}
	if c.HTTPPasskey != nil && c.Passkey == nil {
		return identity.InvalidInputError{Field: "reference_http_passkey"}
	}
	if c.Passkey != nil && (c.OTP == nil || c.Session == nil || c.PasswordSignin == nil || c.PasswordVerification == nil) {
		return identity.InvalidInputError{Field: "reference_passkey"}
	}
	if c.Anonymous != nil && c.OTP == nil || c.HTTPAnonymous != nil && c.Anonymous == nil {
		return identity.InvalidInputError{Field: "reference_anonymous"}
	}
	if c.HTTPEmailOTPChange != nil && (c.Email == nil || c.Email.OTPChange == nil || c.Session == nil || c.OTP == nil || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_email_otp_change"}
	}
	if c.HTTPEmailOTPVerification != nil && (c.Email == nil || c.Email.OTPVerification == nil || c.Session == nil || c.OTP == nil || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_email_otp"}
	}
	if c.HTTPEmailRequests != nil && (c.Email == nil || c.Session == nil || c.OTP == nil || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_email_requests"}
	}
	if c.HTTPEmailAddresses != nil && (c.Email == nil || c.Email.Addresses == nil || c.Session == nil) {
		return identity.InvalidInputError{Field: "reference_http_email_addresses"}
	}
	if err := validateEmailSelection(c); err != nil {
		return err
	}
	if c.HTTPMFADisable != nil && (!c.HTTPMFADisable.SecurityKeyDisable && (c.MFAEnrollment == nil || c.MFAEnrollment.Disable == nil) || c.HTTPMFADisable.SecurityKeyDisable && (c.SecurityKeys == nil || c.SecurityKeys.Disable == nil) || c.Session == nil) {
		return identity.InvalidInputError{Field: "reference_http_mfa_disable"}
	}
	if c.HTTPMFAFactorUpdate != nil && (!c.HTTPMFAFactorUpdate.SecurityKeyRemoval && (c.MFAEnrollment == nil || c.MFAEnrollment.FactorManagement == nil) || c.HTTPMFAFactorUpdate.SecurityKeyRemoval && (c.SecurityKeys == nil || c.SecurityKeys.Removal == nil) || c.Session == nil) {
		return identity.InvalidInputError{Field: "reference_http_mfa_factor_update"}
	}
	if c.HTTPMFAList != nil && (!(c.MFAEnrollment != nil && c.MFAEnrollment.Listing || c.MFAOTPEnrollment != nil && c.MFAOTPEnrollment.Listing) || c.Session == nil) {
		return identity.InvalidInputError{Field: "reference_http_mfa_list"}
	}
	if c.HTTPAdminMFARecoveryIssue != nil && (c.AdminMFARecoveryIssue == nil || c.Session == nil || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_admin_mfa_recovery_issue"}
	}
	if c.HTTPAdminMFAReset != nil && (c.AdminMFAReset == nil || c.Session == nil || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_admin_mfa_reset"}
	}
	if c.HTTPMFARecoveryRegeneration != nil && (c.MFAEnrollment == nil || c.MFAEnrollment.Regeneration == nil || c.Session == nil) {
		return identity.InvalidInputError{Field: "reference_http_mfa_regeneration"}
	}
	if c.HTTPMFATrustedDeviceRevoke != nil && (c.MFAEnrollment == nil || c.MFAEnrollment.TrustedDeviceRevoke == nil || c.Session == nil) {
		return identity.InvalidInputError{Field: "reference_http_mfa_trusted_device_revoke"}
	}
	if c.HTTPMFAActiveStepUp != nil && (c.MFAEnrollment == nil || c.MFAEnrollment.ActiveStepUp == nil || c.Session == nil) {
		return identity.InvalidInputError{Field: "reference_http_mfa_step_up"}
	}
	if c.HTTPMFAEnrollment != nil && (c.MFAEnrollment == nil || c.PasswordVerification == nil || c.Session == nil) {
		return identity.InvalidInputError{Field: "reference_http_mfa_enrollment"}
	}
	if c.MFAEnrollment != nil && c.PasswordVerification == nil {
		return identity.InvalidInputError{Field: "reference_mfa_enrollment"}
	}
	if c.MFAOTPEnrollment != nil && c.PasswordVerification == nil {
		return identity.InvalidInputError{Field: "reference_mfa_otp_enrollment"}
	}
	if c.HTTPMFA != nil && ((c.HTTPMFA.TOTPVerify && (c.MagicLink == nil || c.MagicLink.TOTP == nil)) || (c.HTTPMFA.PasswordTOTPVerify && (c.PasswordSignin == nil || c.PasswordSignin.TOTP == nil)) || (c.HTTPMFA.PasswordRecoveryUse && (c.PasswordSignin == nil || c.PasswordSignin.Recovery == nil)) || ((c.HTTPMFA.PasswordOTPVerify || c.HTTPMFA.PasswordOTPSend) && (c.PasswordSignin == nil || c.PasswordSignin.OTP == nil))) {
		return identity.InvalidInputError{Field: "reference_http_mfa"}
	}
	if c.HTTPMagicLink != nil && c.MagicLink == nil {
		return identity.InvalidInputError{Field: "reference_http_magic_link"}
	}
	if c.HTTPMagicLinkSessionRefresh && (c.Session == nil || c.HTTPSession == nil || c.HTTPSession.Refresh == nil || c.MagicLink == nil || c.MagicLink.Consume == nil) {
		return identity.InvalidInputError{Field: "reference_http_session_refresh"}
	}
	if c.HTTPEmailOTPSessionRefresh && (c.Session == nil || c.HTTPSession == nil || c.HTTPSession.Refresh == nil || c.OTP == nil || c.OTP.Signin == nil) {
		return identity.InvalidInputError{Field: "reference_http_session_refresh"}
	}
	if c.HTTPPasswordVerification != nil && c.PasswordVerification == nil || c.HTTPPasswordChange != nil && c.PasswordChange == nil {
		return identity.InvalidInputError{Field: "reference_http_password_protection"}
	}
	if c.PasswordChange != nil && c.PasswordVerification == nil {
		return identity.InvalidInputError{Field: "reference_password_change"}
	}
	if c.PasswordVerification != nil && (c.Session == nil || c.PasswordSignin == nil || c.OTP == nil) {
		return identity.InvalidInputError{Field: "reference_password_verification"}
	}
	if c.HTTPSession != nil && c.Session == nil {
		return identity.InvalidInputError{Field: "reference_http_session"}
	}
	if c.Session != nil && (c.OTP == nil || c.OTP.Signin == nil && c.PasswordSignin == nil) {
		return identity.InvalidInputError{Field: "reference_session"}
	}
	if c.PasswordSignup != nil && (c.OTP == nil || c.Delivery == nil) {
		return identity.InvalidInputError{Field: "reference_password_signup"}
	}
	if c.Username != nil && (c.OTP == nil || c.Delivery == nil) {
		return identity.InvalidInputError{Field: "reference_username"}
	}
	if c.HTTPUsername != nil && (c.Username == nil || c.OTP == nil) {
		return identity.InvalidInputError{Field: "reference_http_username"}
	}
	if c.Phone != nil && (c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordVerification == nil || c.PasswordSignin == nil) {
		return identity.InvalidInputError{Field: "reference_phone"}
	}
	if c.HTTPPhoneVerification != nil && c.Phone == nil {
		return identity.InvalidInputError{Field: "reference_http_phone"}
	}
	if c.HTTPPhoneChange != nil && (c.PhoneChange == nil || c.HTTPPhoneVerification != nil) {
		return identity.InvalidInputError{Field: "reference_http_phone_change"}
	}
	if c.PhoneSignin != nil && (c.PasswordSignin == nil || c.Session == nil || c.OTP == nil) || c.HTTPPhoneSignin != nil && c.PhoneSignin == nil {
		return identity.InvalidInputError{Field: "reference_phone_signin"}
	}
	if c.PhonePasswordReset != nil && (c.PasswordSignin == nil || c.Session == nil || c.OTP == nil || c.Delivery == nil || c.DurableAdmission == nil) || c.HTTPPhonePasswordReset != nil && c.PhonePasswordReset == nil {
		return identity.InvalidInputError{Field: "reference_phone_password_reset"}
	}
	if c.EmailOTPReset != nil && (c.PasswordReset == nil || c.PasswordSignin == nil || c.Session == nil || c.OTP == nil || c.Delivery == nil) || c.HTTPEmailOTPReset != nil && (c.EmailOTPReset == nil || c.HTTPEmailSignin != nil || c.HTTPEmailOTPVerification != nil || c.HTTPEmailOTPChange != nil) {
		return identity.InvalidInputError{Field: "reference_email_otp_reset"}
	}
	if c.PhoneOTPSignin != nil && (c.OTP == nil || c.OTP.Signin == nil || c.OTP.PreAuth == nil || c.Session == nil) || c.HTTPPhoneOTPSignin != nil && c.PhoneOTPSignin == nil {
		return identity.InvalidInputError{Field: "reference_phone_otp_signin"}
	}
	if c.PhoneSignup != nil && (c.OTP == nil || c.OTP.Signin == nil || c.OTP.PreAuth == nil || c.Delivery == nil || c.Session == nil) {
		return identity.InvalidInputError{Field: "reference_phone_signup"}
	}
	if c.HTTPPhoneSignup != nil && (c.PhoneSignup == nil || c.HTTPPreAuth == nil || c.HTTPRate == nil || c.HTTPPhoneChange != nil) {
		return identity.InvalidInputError{Field: "reference_http_phone_signup"}
	}
	if c.PasswordSignin != nil && c.OTP == nil {
		return identity.InvalidInputError{Field: "reference_password_signin"}
	}
	if c.PasswordReset != nil && (c.OTP == nil || c.Delivery == nil) {
		return identity.InvalidInputError{Field: "reference_password_reset"}
	}
	if c.MagicLink != nil && (c.OTP == nil || c.Delivery == nil) {
		return identity.InvalidInputError{Field: "reference_magic_link"}
	}
	httpPreAuth, err := composePreAuthHTTP(c)
	if err != nil {
		return err
	}
	httpEmailSignin, err := composeEmailSigninHTTP(c, httpPreAuth)
	if err != nil {
		return err
	}
	httpPasswordReset, err := composePasswordResetHTTP(c, httpPreAuth, s.httpRate)
	if err != nil {
		return err
	}
	// A failed later graph construction must not retain a private rate owner.
	retainedResetHTTP := false
	defer func() {
		if httpPasswordReset != nil && !retainedResetHTTP {
			httpPasswordReset.close()
		}
	}()
	httpPasswordSignin, err := composePasswordSigninHTTP(c, httpPreAuth)
	if err != nil {
		return err
	}
	httpPasswordSignup, err := composePasswordSignupHTTP(c, httpPreAuth)
	if err != nil {
		return err
	}
	httpRegistrationVerification, err := composeRegistrationVerificationHTTP(c, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpRegistrationVerification != nil && !retainedResetHTTP {
			_ = httpRegistrationVerification.rate.Close()
		}
	}()
	if c.OTP == nil && c.Delivery == nil {
		return nil
	}
	if c.OTP == nil || c.Delivery == nil || d.EnvelopeKeys == nil || d.DeliverySender == nil || !c.Delivery.Enqueue.StateTracking {
		return identity.InvalidInputError{Field: "reference_features"}
	}
	for _, policy := range c.Delivery.Enqueue.Policies {
		if !policy.Production {
			return identity.InvalidInputError{Field: "reference_delivery"}
		}
	}
	o := *c.OTP
	if len(o.BootstrapTenantIDs) > 256 {
		return identity.InvalidInputError{Field: "reference_bootstrap_tenants"}
	}
	migrationConfig := featureMigrationConfig{otpSchema: o.Store.Schema, sessionSchema: o.Store.PreAuth.Schema, global: o.Store.GlobalAuthorityID, tenants: slices.Clone(o.BootstrapTenantIDs)}
	if c.PasswordSignup != nil && c.PasswordSignup.Captcha != nil {
		migrationConfig.captchaSchema = c.PasswordSignup.Captcha.Schema
	}
	if usernameSignupCaptcha != nil {
		migrationConfig.captchaSchema = usernameSignupCaptcha.Schema
	}
	if resetCaptcha != nil {
		migrationConfig.captchaSchema = resetCaptcha.Schema
	}
	var magicLinkCaptchaNative *magicpg.RequestCaptchaConfig
	if magicLinkCaptcha != nil {
		var signup *PasswordSignupCaptchaConfiguration
		if c.PasswordSignup != nil {
			signup = c.PasswordSignup.Captcha
		}
		selected, err := magicLinkCaptcha.compose(s.policy, signup)
		if err != nil {
			return err
		}
		magicLinkCaptchaNative = selected
		migrationConfig.captchaSchema = magicLinkCaptcha.Schema
	}
	var signinCaptchaNative *passwordpg.SigninCaptchaConfig
	if signinCaptcha != nil {
		var signup *PasswordSignupCaptchaConfiguration
		if c.PasswordSignup != nil {
			signup = c.PasswordSignup.Captcha
		}
		selected, err := signinCaptcha.compose(s.policy, signup)
		if err != nil {
			return err
		}
		signinCaptchaNative = &selected
		migrationConfig.captchaSchema = signinCaptcha.Schema
	}
	var phoneSigninCaptchaNative *passwordpg.SigninCaptchaConfig
	if phoneSigninCaptcha != nil {
		var signup *PasswordSignupCaptchaConfiguration
		if c.PasswordSignup != nil {
			signup = c.PasswordSignup.Captcha
		}
		selected, err := phoneSigninCaptcha.composePhone(s.policy, signup)
		if err != nil {
			return err
		}
		phoneSigninCaptchaNative = &selected
		migrationConfig.captchaSchema = phoneSigninCaptcha.Schema
	}
	var usernameSigninCaptchaNative *passwordpg.SigninCaptchaConfig
	if usernameSigninCaptcha != nil {
		var signup *PasswordSignupCaptchaConfiguration
		if c.PasswordSignup != nil {
			signup = c.PasswordSignup.Captcha
		}
		selected, err := usernameSigninCaptcha.composeUsername(s.policy, signup)
		if err != nil {
			return err
		}
		usernameSigninCaptchaNative = &selected
		migrationConfig.captchaSchema = usernameSigninCaptcha.Schema
	}
	var anonymousSigninCaptchaNative *anonymouspg.SigninCaptchaConfig
	if captcha := profiles.anonymousSigninCaptcha; captcha != nil {
		if migrationConfig.captchaSchema != "" && migrationConfig.captchaSchema != captcha.Schema {
			return invalidAnonymousSigninCaptcha()
		}
		var signup *PasswordSignupCaptchaConfiguration
		if c.PasswordSignup != nil {
			signup = c.PasswordSignup.Captcha
		}
		selected, err := captcha.compose(s.policy, signup)
		if err != nil {
			return err
		}
		anonymousSigninCaptchaNative = selected
		migrationConfig.captchaSchema = captcha.Schema
	}
	var passkeySigninCaptchaNative *passkeypg.SigninCaptchaConfig
	if captcha := profiles.passkeySigninCaptcha; captcha != nil {
		if migrationConfig.captchaSchema != "" && migrationConfig.captchaSchema != captcha.Schema {
			return invalidPasskeySigninCaptcha()
		}
		var signup *PasswordSignupCaptchaConfiguration
		if c.PasswordSignup != nil {
			signup = c.PasswordSignup.Captcha
		}
		selected, err := captcha.compose(s.policy, signup)
		if err != nil {
			return err
		}
		passkeySigninCaptchaNative = &selected
		migrationConfig.captchaSchema = captcha.Schema
	}
	migrationConfig.cancellation = c.Delivery.Enqueue.Cancellation
	migrationConfig.receiptTracking = c.Delivery.Enqueue.ReceiptTracking
	migrationConfig.receipts = c.Delivery.Enqueue.Receipts != nil
	migrationConfig.reconciliation = c.Delivery.Enqueue.Reconciliation != nil
	if reconciliation := c.Delivery.Enqueue.Reconciliation; reconciliation != nil {
		migrationConfig.notificationRetry = slices.ContainsFunc(reconciliation.Providers, func(provider deliverypg.ReconciliationProvider) bool {
			return provider.NotificationRetry != nil
		})
	}
	if o.Session != nil {
		migrationConfig.authenticatedSchema = o.Session.Store.Schema
	}
	if o.Signin != nil {
		profile, _, err := o.Policy.Bindings()
		if err != nil || profile.Purpose != otp.PurposeSignin || migrationConfig.sessionSchema == "" || o.Signin.Profile.GlobalAuthorityID != o.Store.GlobalAuthorityID || o.Signin.Profile.PolicyNamespace != o.Store.UserPolicyNamespace {
			return identity.InvalidInputError{Field: "reference_otp_signin"}
		}
		migrationConfig.signinSchema = o.Signin.Session.Schema
	}
	preauthOwner, err := composeOTPPreAuth(d.PostgreSQL, o)
	if err != nil {
		return err
	}
	migrationConfig.preauthIssue = preauthOwner != nil
	if err := migrationConfig.validateNamespaces(c.Velocity.Schema); err != nil {
		return err
	}
	// Validate explicit bootstrap inputs without IO before retaining the graph.
	if _, err := (kernel.DirectoryAuthorityMigrationSource{Base: kernel.MigrationSource{}, Version: 1016, GlobalAuthorityID: migrationConfig.global, TenantIDs: migrationConfig.tenants}).Load(context.Background()); err != nil {
		return err
	}
	if o.RiskTimeout < time.Millisecond || o.RiskTimeout > 5*time.Second || o.RiskTimeout > o.Timeout || o.AuditTimeout < time.Millisecond || o.AuditTimeout > o.RiskTimeout {
		return identity.InvalidInputError{Field: "reference_risk"}
	}
	crypto, err := envelope.NewService(d.EnvelopeKeys)
	if err != nil {
		return err
	}
	sink, err := auditpg.New(d.PostgreSQL.Raw(), auditpg.Config{})
	if err != nil {
		return err
	}
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: s.policy, Keys: s.keys, Store: velocityCounterRouter{state: s}, Clock: time.Now, Timeout: o.RiskTimeout})
	if err != nil {
		return err
	}
	evaluator, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: s.policy, Counters: &counters, Clock: time.Now, Timeout: o.RiskTimeout, DecisionAudit: &risk.DecisionAuditConfig{
		PolicyID: o.RiskPolicyID, Timeout: o.AuditTimeout, Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed},
		// Retry only the immutable original event through its idempotent owner.
		// Failure still denies; this is not a durable outage backlog or a claim
		// that complete operational audit recovery has been implemented.
		OnLoss: func(ctx context.Context, lost risk.DecisionDelivery) error {
			_, err := sink.Append(ctx, lost.Record())
			return err
		},
	}})
	if err != nil {
		return err
	}
	deliveryOwner, err := deliverypg.NewUninitializedEnqueueService(d.PostgreSQL, c.Delivery.Enqueue, crypto, o.RequestKeys.Policy.Authorization, c.Delivery.Templates)
	if err != nil {
		return err
	}
	otpConfig := otppg.SendConfig{
		Store: o.Store, Codec: o.Codec, Session: o.Session, Delivery: c.Delivery.Enqueue.Custody,
		Coordinator: o.Coordinator, RequestKeys: o.RequestKeys, Risk: risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: o.ConfigurationID, Keys: o.RiskKeys},
		Policy: o.Policy, TemplateID: o.TemplateID, TemplateVersion: o.TemplateVersion, LocaleChain: o.LocaleChain, Templates: c.Delivery.Templates,
		ProviderVersion: o.ProviderVersion, PolicyID: o.PolicyID, PolicyVersion: o.PolicyVersion, PreAuthAction: o.PreAuthAction,
		IntentKey: o.IntentKey, IdentifierKey: o.IdentifierKey, Timeout: o.Timeout,
	}
	// Only the send owner carries the selected hooks; the owners below reuse
	// otpConfig without them.
	sendConfig := otpConfig
	sendConfig.Hooks = c.OperationHooks.runnerFor(EmailOTPSendHookOperation)
	var otpOwner *otppg.SendService
	if profiles.otpSendCaptcha != nil {
		profile := profiles.otpSendCaptcha
		// CAPTCHA issuance reads its journal back under this explicit policy.
		if o.Coordinator.QueryPolicy == nil {
			return identity.InvalidInputError{Field: "reference_otp_send_captcha"}
		}
		if c.PasswordSignup != nil && !managedSiteMatches(c.PasswordSignup.Captcha, PasswordSignupCaptchaConfiguration(*profile)) {
			return identity.InvalidInputError{Field: "reference_otp_send_captcha"}
		}
		// With OTP signin CAPTCHA in the same graph, both routes share one
		// evidence store and replay scope, so one response serves one route.
		var shared *PasswordSignupCaptchaConfiguration
		if profiles.otpSigninCaptcha != nil {
			signin := PasswordSignupCaptchaConfiguration(*profiles.otpSigninCaptcha)
			shared = &signin
		}
		selected, e := PasswordSigninCaptchaConfiguration(*profile).composeForAction(s.policy, shared, "identity.otp.send")
		if e != nil {
			return e
		}
		if migrationConfig.captchaSchema != "" && migrationConfig.captchaSchema != profile.Schema {
			return identity.InvalidInputError{Field: "reference_otp_send_captcha"}
		}
		migrationConfig.captchaSchema = profile.Schema
		if e := migrationConfig.validateNamespaces(c.Velocity.Schema); e != nil {
			return e
		}
		otpOwner, err = otppg.NewSendServiceWithCaptcha(d.PostgreSQL, sendConfig, crypto, otppg.SendCaptchaConfig{ConfigurationID: selected.ConfigurationID, Repository: selected.Repository, Issuer: selected.Issuer})
	} else {
		otpOwner, err = otppg.NewSendService(d.PostgreSQL, sendConfig, crypto)
	}
	if err != nil {
		return err
	}
	if err := composeEmailSigninCheck(c, httpEmailSignin, otpOwner, s.httpRate); err != nil {
		return err
	}
	checkRetained := false
	defer func() {
		// Any error return, before or after the feature state is published,
		// leaves no check rate limiter open.
		if !checkRetained {
			httpEmailSignin.close()
		}
	}()
	firstPasswordOwner, err := composeFirstPassword(c, d, otpConfig, crypto)
	if err != nil {
		return err
	}
	var signinOwner *otppg.SigninService
	if o.Signin != nil {
		signinConfig := *o.Signin
		if signinConfig.LastLoginMethod != nil || signinConfig.LastLoginMethodID != "" {
			return identity.InvalidInputError{Field: "reference_session_last_login_method"}
		}
		if emailOTPLastLoginSelected(c) {
			policy := *c.Session.LastLoginMethod
			signinConfig.LastLoginMethod, signinConfig.LastLoginMethodID = &policy, EmailOTPLoginMethod
		}
		if c.HTTPEmailSignin != nil {
			// Public email login must compose real native factor authority;
			// a permissive application authorizer cannot downgrade enrolled MFA.
			signinConfig.RequireKnownEmptyFactors = true
		}
		migrationConfig.otpSigninFactors = signinConfig.RequireKnownEmptyFactors || firstPasswordOwner != nil
		if profiles.otpSigninCaptcha != nil {
			profile := profiles.otpSigninCaptcha
			if c.PasswordSignup != nil && !managedSiteMatches(c.PasswordSignup.Captcha, PasswordSignupCaptchaConfiguration(*profile)) {
				return identity.InvalidInputError{Field: "reference_otp_signin_captcha"}
			}
			selected, e := PasswordSigninCaptchaConfiguration(*profile).composeForAction(s.policy, nil, "identity.otp.signin")
			if e != nil {
				return e
			}
			if migrationConfig.captchaSchema != "" && migrationConfig.captchaSchema != profile.Schema {
				return identity.InvalidInputError{Field: "reference_otp_signin_captcha"}
			}
			migrationConfig.captchaSchema = profile.Schema
			if e := migrationConfig.validateNamespaces(c.Velocity.Schema); e != nil {
				return e
			}
			signinOwner, err = otppg.NewSigninServiceWithCaptcha(otpOwner, signinConfig, otppg.SigninCaptchaConfig{ConfigurationID: selected.ConfigurationID, Repository: selected.Repository, Issuer: selected.Issuer, Risk: otpConfig.Risk})
		} else {
			signinOwner, err = otppg.NewSigninService(otpOwner, signinConfig)
		}
		if err != nil {
			return err
		}
	}
	resetOwner, err := composeSelectedPasswordReset(c, d, evaluator, s.policy, resetCaptcha)
	if err != nil {
		return err
	}
	emailOTPReset, err := composeEmailOTPReset(c, d, resetOwner)
	if err != nil {
		return err
	}
	httpEmailOTPReset, err := composeEmailOTPResetHTTP(c, emailOTPReset, httpPreAuth, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP && httpEmailOTPReset != nil {
			httpEmailOTPReset.close()
		}
	}()
	if emailOTPReset != nil {
		migrationConfig.preauthIssue = true
	}
	magicRequest, magicConsume, err := composeMagicLink(c, d, evaluator, magicLinkCaptchaNative)
	if err != nil {
		return err
	}
	magicPreauth, err := composeMagicLinkPreAuth(d.PostgreSQL, c.MagicLink)
	if err != nil {
		return err
	}
	magicTOTP, err := composeMagicLinkTOTP(c, d, magicRequest, evaluator)
	if err != nil {
		return err
	}
	migrationConfig.magicTOTP = magicTOTP != nil
	migrationConfig.magicSignup = c.MagicLink.retainsSignupHistory()
	if magicPreauth != nil {
		migrationConfig.preauthIssue = true
	}
	if magicConsume != nil {
		migrationConfig.magicSessionSchema = c.MagicLink.Request.Session.Schema
		migrationConfig.magicMFAChallenge = c.MagicLink.Consume.MFA != nil
	}
	httpMagicLink, err := composeMagicLinkHTTP(c, httpPreAuth, s.httpRate)
	if err != nil {
		return err
	}
	httpMFA, err := composeMFAHTTP(c, httpPreAuth, s.httpRate)
	if err != nil {
		if httpMagicLink != nil && httpMagicLink.rate != nil {
			_ = httpMagicLink.rate.Close()
		}
		return err
	}
	defer func() {
		if httpMagicLink != nil && httpMagicLink.rate != nil && !retainedResetHTTP {
			_ = httpMagicLink.rate.Close()
		}
		if httpMFA != nil && !retainedResetHTTP {
			_ = httpMFA.rate.Close()
		}
	}()
	if resetOwner != nil {
		migrationConfig.resetSchema = c.PasswordReset.Native.Session.Schema
	}
	passwordSigninOwner, err := composePasswordSigninOwner(c, d, evaluator, false, signinCaptchaNative)
	if err != nil {
		return err
	}
	var phoneResetEvaluation risk.Evaluator
	if c.PhonePasswordReset != nil {
		// Phone evidence issuance persists its required audit atomically through
		// risk/postgres. Its issuer rejects a second pre-transaction audit owner.
		// Reuse the same counted policy/store without the generic audit wrapper.
		phoneResetEvaluation, err = risk.NewEvaluator(risk.EvaluatorConfig{Policy: s.policy, Counters: &counters, Clock: time.Now, Timeout: o.RiskTimeout})
		if err != nil {
			return err
		}
	}
	phonePasswordResetOwner, err := composePhonePasswordReset(c, d, phoneResetEvaluation, passwordSigninOwner, s)
	if err != nil {
		return err
	}
	if phonePasswordResetOwner != nil {
		migrationConfig.resetSchema = c.PasswordSignin.Native.Session.Schema
		migrationConfig.preauthIssue = true
	} else if c.UserAnonymization.phoneResetOutputHistorySelected() {
		// A retained cleanup profile needs the original storage, not a live
		// phone issuer or a browser route.
		migrationConfig.resetSchema = c.PasswordSignin.Native.Session.Schema
	}
	httpPhonePasswordReset, err := composePhonePasswordResetHTTP(c, phonePasswordResetOwner, httpPreAuth, s.httpRate)
	if err != nil {
		return err
	}
	phoneResetRetained := false
	defer func() {
		if !phoneResetRetained && httpPhonePasswordReset != nil {
			httpPhonePasswordReset.close()
		}
	}()
	passwordTOTP, err := composePasswordTOTP(c, d, passwordSigninOwner, evaluator)
	if err != nil {
		return err
	}
	passwordTrustedDeviceUse, err := composePasswordTrustedDeviceUse(c, passwordTOTP)
	if err != nil {
		return err
	}
	passwordRecovery, err := composePasswordRecovery(c, d, passwordSigninOwner, evaluator)
	if err != nil {
		return err
	}
	passwordOTP, err := composePasswordOTP(c, d, passwordSigninOwner, evaluator)
	if err != nil {
		return err
	}
	migrationConfig.passwordMFA = c.PasswordSignin != nil && c.PasswordSignin.MFA != nil
	migrationConfig.organizationMFAPassword = migrationConfig.passwordMFA && c.Organization != nil && c.Organization.ActiveSelection
	migrationConfig.passwordTOTP = passwordTOTP != nil
	migrationConfig.passwordRecovery = passwordRecovery != nil
	migrationConfig.passwordOTP = passwordOTP != nil
	passwordSignupOwner, err := composePasswordSignup(c, d, evaluator)
	if err != nil {
		return err
	}
	verificationSigninOwner, err := composeVerificationSignin(c, passwordSignupOwner)
	if err != nil {
		return err
	}
	verificationTOTP, err := composeVerificationTOTP(c, d, verificationSigninOwner, evaluator)
	if err != nil {
		return err
	}
	passkeyAuthority, err := composePasskeySessionAuthority(c, d)
	if err != nil {
		return err
	}
	enterpriseOIDCOwner, err := composeEnterpriseOIDC(c, d, evaluator, crypto)
	if err != nil {
		return err
	}
	enterpriseOAuth2Owner, err := composeEnterpriseOAuth2(c, d, evaluator, crypto)
	if err != nil {
		return err
	}
	enterpriseSAMLOwner, err := composeEnterpriseSAML(c, d, evaluator, crypto)
	if err != nil {
		return err
	}
	if enterpriseSAMLOwner != nil && enterpriseSAMLOwner.preauth != nil {
		migrationConfig.preauthIssue = true
	}
	sessionOwner, err := composeSession(c, d, passkeyAuthority, profiles.sessionRefresh)
	if err != nil {
		return err
	}
	localePreferences, err := composeLocalePreferences(c, d, sessionOwner, crypto, passkeyAuthority)
	if err != nil {
		return err
	}
	auditInvestigation, err := composeAuditInvestigation(c, d, sessionOwner)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			auditInvestigation.close()
		}
	}()
	migrationConfig.singleSessionRevocation = sessionOwner != nil
	migrationConfig.sessionRotation = sessionOwner != nil && (sessionOwner.refresh != nil || c.Session.RotationHistory)
	sessionTransfer, err := composeSessionTransfer(c, d, sessionOwner, s.httpRate)
	if err != nil {
		return err
	}
	if sessionTransfer != nil {
		migrationConfig.preauthIssue = true
	}
	sessionBearerIssuance, err := composeSessionBearerIssuance(c, d, sessionOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			sessionBearerIssuance.close()
		}
	}()
	socialOAuthOwner, err := composeSocialOAuth(c, d, sessionOwner, evaluator)
	if err != nil {
		return err
	}
	oauthFirstPassword, err := composeOAuthFirstPassword(c, d, socialOAuthOwner)
	if err != nil {
		return err
	}
	oauthProxyPreview, err := composeOAuthProxyPreview(c, socialOAuthOwner, s.proxyPreviewAuthority, s.proxyMaintenance.valid())
	if err != nil {
		return err
	}
	oneTapOwner, err := composeOneTap(c, d, sessionOwner, evaluator)
	if err != nil {
		return err
	}
	if oneTapOwner != nil {
		migrationConfig.preauthIssue = true
	}
	passwordVerificationOwner, err := composePasswordVerification(c, d, evaluator)
	if err != nil {
		return err
	}
	adminMFAReset, err := composeAdminMFAReset(c, d)
	if err != nil {
		return err
	}
	adminMFARecoveryIssue, err := composeAdminMFARecoveryIssue(c, d, c.AdminMFARecoveryIssue)
	if err != nil {
		return err
	}
	userAnonymization, err := composeUserAnonymization(c, d, passwordVerificationOwner, phonePasswordResetOwner, crypto)
	if err != nil {
		return err
	}
	// Every graph records the lifecycle consumers it composes, whether or not
	// it selects user anonymization, so no graph's consumers can later be
	// taken for never composed.
	lifecycleComposition := newUserAnonymizationComposition(c, profiles)
	if userAnonymization != nil {
		userAnonymization.settlement, err = composeUserAnonymizationSettlement(c, d, userAnonymizationAbsence{composition: lifecycleComposition})
		if err != nil {
			return err
		}
	}
	if userAnonymization != nil {
		userAnonymization.composition = lifecycleComposition
	}
	selfDeletion, err := composeSelfDeletion(c, d, passwordVerificationOwner, sessionOwner)
	if err != nil {
		return err
	}
	if userAnonymization != nil && profiles.mfaReplacementOutputCleanup != nil {
		choice := *profiles.mfaReplacementOutputCleanup
		userAnonymization.mfaReplacementOutputCleanup = &choice
		if userAnonymization.mfaMaterialCleanup != nil {
			userAnonymization.mfaMaterialCleanup.replacementOutputs = choice.Enable
		}
	}
	if userAnonymization != nil {
		selection := kernel.UserAnonymizeConsumerSelection{
			ID: "identity/mfa", Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"],
			RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion,
		}
		// MFA completion records the acknowledgement only once no MFA output
		// remains, so it selects every TOTP output eraser its graph needs.
		if userAnonymization.mfaCompletion != nil && c.MFAEnrollment != nil {
			if profiles.totpProvisioningOutputCleanup == nil {
				profiles.totpProvisioningOutputCleanup = &TOTPProvisioningOutputCleanupConfiguration{Enable: true}
			}
			if profiles.totpStepUpOutputCleanup == nil && c.MFAEnrollment.ActiveStepUp != nil {
				profiles.totpStepUpOutputCleanup = &TOTPStepUpOutputCleanupConfiguration{Enable: true}
			}
			if profiles.totpAbortedEnrollmentOutputCleanup == nil {
				profiles.totpAbortedEnrollmentOutputCleanup = &TOTPAbortedEnrollmentOutputCleanupConfiguration{Enable: true}
			}
			if !profiles.totpProvisioningOutputCleanup.Enable || profiles.totpStepUpOutputCleanup != nil && !profiles.totpStepUpOutputCleanup.Enable ||
				!profiles.totpAbortedEnrollmentOutputCleanup.Enable {
				return identity.InvalidInputError{Field: "reference_user_anonymization_mfa_completion"}
			}
		}
		if profiles.totpProvisioningOutputCleanup != nil {
			choice := *profiles.totpProvisioningOutputCleanup
			userAnonymization.totpProvisioningOutputCleanup = &choice
			userAnonymization.totpProvisioningOutputSelection = selection
		}
		if profiles.totpStepUpOutputCleanup != nil {
			choice := *profiles.totpStepUpOutputCleanup
			userAnonymization.totpStepUpOutputCleanup = &choice
			userAnonymization.totpStepUpOutputSelection = selection
		}
		if profiles.totpAbortedEnrollmentOutputCleanup != nil {
			choice := *profiles.totpAbortedEnrollmentOutputCleanup
			userAnonymization.totpAbortedEnrollmentOutputCleanup = &choice
			userAnonymization.totpAbortedEnrollmentOutputSelection = kernel.UserAnonymizeTOTPEnrollmentOutputSelection{
				Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
			}
		}
		if profiles.trustedDeviceOutputCleanup != nil {
			choice := *profiles.trustedDeviceOutputCleanup
			userAnonymization.trustedDeviceOutputCleanup = &choice
			userAnonymization.trustedDeviceOutputSelection = selection
			userAnonymization.trustedDeviceOutputRevocationHistory = c.MFAEnrollment != nil && c.MFAEnrollment.TrustedDeviceRevoke != nil
		}
		if profiles.mfaOTPInputCleanup != nil {
			otpInput, err := newMFAOTPInputCleanupState(c, d, *profiles.mfaOTPInputCleanup)
			if err != nil {
				return err
			}
			userAnonymization.mfaOTPInputCleanup = otpInput
		}
	}
	if err := composeSocialOAuthUnlink(c.SocialOAuth, socialOAuthOwner, passwordVerificationOwner); err != nil {
		return err
	}
	if err := composeAccountUnlinkHTTP(c, socialOAuthOwner, sessionOwner, passwordVerificationOwner, s.httpRate); err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP && socialOAuthOwner != nil && socialOAuthOwner.unlinkHTTP != nil {
			_ = socialOAuthOwner.unlinkHTTP.config.Rate.Close()
		}
	}()
	// The organization owner's TOTP profiles borrow the MFA step-up issuer,
	// so the MFA enrollment owner is composed first.
	mfaEnrollmentOwner, err := composeMFAEnrollment(c, d, passwordVerificationOwner, evaluator, resetOwner)
	if err != nil {
		return err
	}
	// Organization owner actions may take OTP step-up proofs, so the OTP
	// owner is composed first.
	mfaOTPEnrollmentOwner, err := composeMFAOTPEnrollment(c, d, passwordVerificationOwner, evaluator, resetOwner, localePreferences)
	if err != nil {
		return err
	}
	// Organization owner actions may also take security-key step-up proofs.
	securityKeyStepUpOwner, err := composeSecurityKeyStepUp(c, d, evaluator)
	if err != nil {
		return err
	}
	if err := validateSecurityKeyRemovalSelection(c); err != nil {
		return err
	}
	securityKeyRemovalOwner, err := composeSecurityKeyRemoval(c, d, securityKeyStepUpOwner, resetOwner)
	if err != nil {
		return err
	}
	if err := validateSecurityKeyDisableSelection(c); err != nil {
		return err
	}
	securityKeyDisableOwner, err := composeSecurityKeyDisable(c, d, securityKeyStepUpOwner, resetOwner)
	if err != nil {
		return err
	}
	organizationOwner, err := composeOrganization(c, d, sessionOwner, deliveryOwner, passwordVerificationOwner, mfaEnrollmentOwner, mfaOTPEnrollmentOwner, securityKeyStepUpOwner, profiles)
	if err != nil {
		return err
	}
	if profiles.organizationMFAInvitations {
		if err := selectOrganizationMFAInvitations(c, organizationOwner); err != nil {
			return err
		}
	}
	impersonationOwner, err := composeImpersonation(c, d, sessionOwner, crypto)
	if err != nil {
		return err
	}
	userStatusOwner, err := composeUserStatusAdministration(c, d)
	if err != nil {
		return err
	}
	auditRetentionPolicyAdmin, err := composeAuditRetentionPolicyAdministration(c, d)
	if err != nil {
		return err
	}
	auditLegalHoldAdmin, err := composeAuditLegalHoldAdministration(c, d)
	if err != nil {
		return err
	}
	auditRetentionDeletion, err := composeAuditRetentionDeletion(c, d)
	if err != nil {
		return err
	}
	privacyArchiveHold, err := composePrivacyArchiveHoldAdministration(c, d)
	if err != nil {
		return err
	}
	globalAuthorityAdvance, err := composeGlobalAuthorityAdvance(c, d)
	if err != nil {
		return err
	}
	apiKeyOwner, err := composeAPIKey(c, d.PostgreSQL, sessionOwner, organizationOwner, s.policy, evaluator)
	if err != nil {
		return err
	}
	// No fallback: a selected archive observer that no revoker bound is a
	// composition error, never a silent no-op.
	if organizationOwner != nil && organizationOwner.retirement != nil && !organizationOwner.retirement.bound() {
		return identity.InvalidInputError{Field: "reference_api_key_organization_archive"}
	}
	oauthUserAPIKey, err := s.composeOAuthUserAPIKeyExchange(c, d, apiKeyOwner)
	if err != nil {
		return err
	}
	oauthOrganizationAPIKey, err := s.composeOAuthOrganizationAPIKeyExchange(c, d, apiKeyOwner, organizationOwner)
	if err != nil {
		return err
	}
	httpOrganization, err := composeOrganizationHTTP(c, organizationOwner, s.httpRate)
	if err != nil {
		return err
	}
	httpOrganizationMFAReads, err := composeOrganizationMFAReadHTTP(c, d, profiles.organizationMFAReads, sessionOwner, s.httpRate, profiles.organizationMFAReadProfile)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpOrganization.close()
			httpOrganizationMFAReads.close()
		}
	}()
	httpOrganizationCookieReads, err := composeOrganizationCookieReadHTTP(c, d, profiles.organizationCookieReads, sessionOwner, s.httpRate, passkeyAuthority)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpOrganizationCookieReads.close()
		}
	}()
	directorySync, err := composeDirectorySync(c, d, crypto, sessionOwner, organizationOwner, httpOrganization, s.httpRate)
	if err != nil {
		return err
	}
	if profiles.directoryRoleInventory.valid() {
		directorySync.roleInventorySchema = profiles.directoryRoleInventory
	}
	defer func() {
		if !retainedResetHTTP {
			directorySync.close()
		}
	}()
	if mixed := directorySync.mixedSource(); mixed != nil && mixed.groupWithdrawal &&
		profiles.directoryMemberInventory != DirectoryMemberInventoryValidate {
		return identity.InvalidInputError{Field: "reference_directory_mixed_apply"}
	}
	if phase := profiles.directoryMemberInventory; phase.valid() {
		directorySync.memberInventorySchema = phase
		if phase == DirectoryMemberInventoryValidate && directorySync.groups.executor != nil {
			executor, err := directorySync.groups.executor.WithMemberSourceProvenance()
			if err != nil {
				return err
			}
			directorySync.groups.executor = executor
		}
	}
	providerSourceAdoption, err := composeDirectoryProviderSourceAdoption(c, d, crypto, sessionOwner, organizationOwner)
	if err != nil {
		return err
	}
	if providerSourceAdoption != nil {
		providerSourceAdoption.schema = profiles.directoryProviderSourceAdoption
	}
	scimBulk, err := s.composeSCIMBulk(c, d)
	if err != nil {
		return err
	}
	managedSCIMRead, err := s.composeManagedSCIMRead(c, d, sessionOwner, organizationOwner)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			managedSCIMRead.close()
		}
	}()
	managedSCIMCreate, err := s.composeManagedSCIMCreate(c, d, sessionOwner, organizationOwner, httpOrganization, profiles.managedSCIMTokenRevokeCookieOrigins)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			managedSCIMCreate.close()
		}
	}()
	if err := composeImpersonationAdminHTTP(c, impersonationOwner, s.httpRate, httpOrganization, directorySync, managedSCIMCreate); err != nil {
		return err
	}
	scimFinalization, err := composeSCIMConnectionDeletionFinalization(c, d, sessionOwner, organizationOwner)
	if err != nil {
		return err
	}
	if err := composeOrganizationDeletionSCIMCascade(c, d, organizationOwner, scimFinalization); err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			impersonationOwner.close()
		}
	}()
	if err := composeUserStatusHTTP(c, userStatusOwner, s.httpRate, httpOrganization, directorySync, managedSCIMCreate, impersonationOwner); err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			userStatusOwner.closeHTTP()
		}
	}()
	adminCandidates := referenceAdminRateCandidates(httpOrganization, directorySync, managedSCIMCreate, impersonationOwner)
	if userStatusOwner != nil && userStatusOwner.http != nil {
		adminCandidates = append(adminCandidates, userStatusOwner.http.admin)
	}
	managedSCIMReconcile, err := s.composeManagedSCIMConnectionReconcile(c, d, sessionOwner, organizationOwner, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			managedSCIMReconcile.close()
		}
	}()
	if managedSCIMReconcile != nil {
		adminCandidates = append(adminCandidates, managedSCIMReconcile.admin)
	}
	ssoDomainVerification, err := composeSSODomainVerification(c, d, crypto, sessionOwner, organizationOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			ssoDomainVerification.close()
		}
	}()
	if ssoDomainVerification != nil && ssoDomainVerification.admin != nil {
		adminCandidates = append(adminCandidates, ssoDomainVerification.admin)
	}
	ssoProviderUpdate, err := composeSSOProviderUpdate(c, d, crypto, sessionOwner, organizationOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			ssoProviderUpdate.close()
		}
	}()
	if ssoProviderUpdate != nil && ssoProviderUpdate.admin != nil {
		adminCandidates = append(adminCandidates, ssoProviderUpdate.admin)
	}
	credentialsProtocol := "oidc"
	if profiles.ssoProviderCredentialsOAuth2 {
		credentialsProtocol = "oauth2"
	}
	if profiles.ssoProviderCredentialsSAMLTrustedOrigin != "" {
		credentialsProtocol = "saml"
	}
	ssoProviderCredentials, err := composeSSOProviderCredentialsForSelection(c, d, crypto, sessionOwner, organizationOwner, credentialsProtocol, profiles.ssoProviderCredentialsSAMLTrustedOrigin)
	if err != nil {
		return err
	}
	httpSSOProviderCredentials, err := composeHTTPSSOProviderCredentials(c, ssoProviderCredentials, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpSSOProviderCredentials.close()
		}
	}()
	if httpSSOProviderCredentials != nil {
		adminCandidates = append(adminCandidates, httpSSOProviderCredentials.admin)
	}
	ssoProviderDeletion, err := composeSSOProviderDeletion(c, c.SSOProviderDeletion, d, crypto, sessionOwner, organizationOwner)
	if err != nil {
		return err
	}
	ssoProviderDeletionSession, err := composeSSOProviderDeletionSessionGraph(c, ssoProviderDeletion, enterpriseOIDCOwner, enterpriseOAuth2Owner)
	if err != nil {
		return err
	}
	ssoProviderDeletionSessionCache, err := composeSSOProviderDeletionSessionCache(c, ssoProviderDeletionSession, sessionOwner)
	if err != nil {
		return err
	}
	ssoProviderDeletionAudit, err := composeSSOProviderDeletionAudit(c.SSOProviderDeletionAudit, ssoProviderDeletion)
	if err != nil {
		return err
	}
	ssoProviderDeletionOIDCCredential, err := composeSSOProviderDeletionOIDCCredential(c.SSOProviderDeletionOIDCCredential, ssoProviderDeletion)
	if err != nil {
		return err
	}
	ssoProviderDeletionOrganization, err := composeSSOProviderDeletionOrganization(c.SSOProviderDeletionOrganization, ssoProviderDeletion)
	if err != nil {
		return err
	}
	ssoProviderDeletionAuthorization, err := composeSSOProviderDeletionAuthorization(c.SSOProviderDeletionAuthorization, ssoProviderDeletionOrganization)
	if err != nil {
		return err
	}
	if c.SSOProviderDeletionAuthorizationCacheHistory && ssoProviderDeletion == nil {
		return identity.InvalidInputError{Field: "reference_sso_provider_deletion_authorization_cache_history"}
	}
	ssoProviderDeletionAuthorizationCache, err := composeSSOProviderDeletionAuthorizationCache(c, ssoProviderDeletionAuthorization)
	if err != nil {
		return err
	}
	ssoProviderDeletionSCIM, err := composeSSOProviderDeletionSCIM(c.SSOProviderDeletionSCIM, ssoProviderDeletion)
	if err != nil {
		return err
	}
	ssoProviderDeletionSCIMOrganization, err := composeSSOProviderDeletionSCIMOrganization(c.SSOProviderDeletionSCIMOrganization, ssoProviderDeletion)
	if err != nil {
		return err
	}
	httpSSOProviderDeletion, err := composeHTTPSSOProviderDeletion(c, ssoProviderDeletion, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpSSOProviderDeletion.close()
		}
	}()
	if httpSSOProviderDeletion != nil {
		adminCandidates = append(adminCandidates, httpSSOProviderDeletion.admin)
	}
	ssoProviderDisable, err := composeSSOProviderDisable(c, d, crypto, sessionOwner, organizationOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			ssoProviderDisable.close()
		}
	}()
	if ssoProviderDisable != nil && ssoProviderDisable.admin != nil {
		adminCandidates = append(adminCandidates, ssoProviderDisable.admin)
	}
	ssoProviderEnable, err := composeSSOProviderEnable(c, d, crypto, sessionOwner, organizationOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			ssoProviderEnable.close()
		}
	}()
	if ssoProviderEnable != nil && ssoProviderEnable.admin != nil {
		adminCandidates = append(adminCandidates, ssoProviderEnable.admin)
	}
	ssoProviderRegisterOIDC, err := composeSSOProviderRegisterOIDC(c, d, crypto, sessionOwner, organizationOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			ssoProviderRegisterOIDC.close()
		}
	}()
	if ssoProviderRegisterOIDC != nil && ssoProviderRegisterOIDC.admin != nil {
		adminCandidates = append(adminCandidates, ssoProviderRegisterOIDC.admin)
	}
	ssoProviderRegisterOAuth, err := composeSSOProviderRegisterOAuth(c, d, crypto, sessionOwner, organizationOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			ssoProviderRegisterOAuth.close()
		}
	}()
	if ssoProviderRegisterOAuth != nil && ssoProviderRegisterOAuth.admin != nil {
		adminCandidates = append(adminCandidates, ssoProviderRegisterOAuth.admin)
	}
	ssoProviderRegisterSAML, err := composeSSOProviderRegisterSAML(c, d, crypto, sessionOwner, organizationOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			ssoProviderRegisterSAML.close()
		}
	}()
	if ssoProviderRegisterSAML != nil && ssoProviderRegisterSAML.admin != nil {
		adminCandidates = append(adminCandidates, ssoProviderRegisterSAML.admin)
	}
	ssoEnforcementUpdate, err := composeSSOEnforcementUpdate(c, d, crypto, sessionOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			ssoEnforcementUpdate.close()
		}
	}()
	if ssoEnforcementUpdate != nil && ssoEnforcementUpdate.admin != nil {
		adminCandidates = append(adminCandidates, ssoEnforcementUpdate.admin)
	}
	ssoBreakGlassIssue, err := composeSSOBreakGlassIssue(c, d, crypto, sessionOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			ssoBreakGlassIssue.close()
		}
	}()
	if ssoBreakGlassIssue != nil && ssoBreakGlassIssue.admin != nil {
		adminCandidates = append(adminCandidates, ssoBreakGlassIssue.admin)
	}
	ssoBreakGlassConsume, err := composeSSOBreakGlassConsume(c, d)
	if err != nil {
		return err
	}
	httpSSOBreakGlassConsume, err := composeHTTPSSOBreakGlassConsume(c, crypto, ssoBreakGlassConsume, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpSSOBreakGlassConsume.close()
		}
	}()
	if httpSSOBreakGlassConsume != nil {
		adminCandidates = append(adminCandidates, httpSSOBreakGlassConsume.admin)
	}
	adminSessionList, err := composeAdminSessionList(c, d, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			adminSessionList.close()
		}
	}()
	if adminSessionList != nil {
		adminCandidates = append(adminCandidates, adminSessionList.admin)
	}
	adminAuthorization, err := composeAdminAuthorization(c, d, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			adminAuthorization.close()
		}
	}()
	if adminAuthorization != nil && adminAuthorization.admin != nil {
		adminCandidates = append(adminCandidates, adminAuthorization.admin)
	}
	adminSessionRevoke, err := composeAdminSessionRevoke(c, d, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			adminSessionRevoke.close()
		}
	}()
	if adminSessionRevoke != nil {
		adminCandidates = append(adminCandidates, adminSessionRevoke.admin)
	}
	adminSessionRevokeAll, err := composeAdminSessionRevokeAll(c, d, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			adminSessionRevokeAll.close()
		}
	}()
	if adminSessionRevokeAll != nil {
		adminCandidates = append(adminCandidates, adminSessionRevokeAll.admin)
	}
	adminPasswordSet, err := composeAdminPasswordSet(c, d, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			adminPasswordSet.close()
		}
	}()
	if adminPasswordSet != nil && adminPasswordSet.http != nil {
		adminCandidates = append(adminCandidates, adminPasswordSet.http.admin)
	}
	passwordCompromise, err := composePasswordCompromise(c, d)
	if err != nil {
		return err
	}
	apiKeyDeleteExpired, err := composeAPIKeyDeleteExpired(c, d, sessionOwner, organizationOwner, s.policy, evaluator, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			apiKeyDeleteExpired.close()
		}
	}()
	if apiKeyDeleteExpired != nil {
		adminCandidates = append(adminCandidates, apiKeyDeleteExpired.admin)
	}
	if c.UserAnonymization != nil {
		// Selection admits at most one API-key storage graph.
		keys := apiKeyOwner
		if apiKeyDeleteExpired != nil {
			keys = apiKeyDeleteExpired.keys
		}
		if err := attachUserAnonymizationAPIKey(c, d, userAnonymization, keys, c.PasswordVerification.Native.Coordinator.MaximumDuration); err != nil {
			return err
		}
	}
	httpAdminMFARecoveryIssue, err := composeAdminMFARecoveryIssueHTTP(c, adminMFARecoveryIssue, sessionOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpAdminMFARecoveryIssue.close()
		}
	}()
	if httpAdminMFARecoveryIssue != nil {
		adminCandidates = append(adminCandidates, httpAdminMFARecoveryIssue.admin)
	}
	httpAdminMFAReset, err := composeAdminMFAResetHTTP(c, adminMFAReset, sessionOwner, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpAdminMFAReset.close()
		}
	}()
	if httpAdminMFAReset != nil {
		adminCandidates = append(adminCandidates, httpAdminMFAReset.admin)
	}
	httpAuditRetentionPolicyUpdate, err := composeAuditRetentionPolicyHTTP(c, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpAuditRetentionPolicyUpdate.close()
		}
	}()
	if httpAuditRetentionPolicyUpdate != nil {
		adminCandidates = append(adminCandidates, httpAuditRetentionPolicyUpdate.admin)
	}
	httpAuditLegalHold, err := composeAuditLegalHoldHTTP(c, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpAuditLegalHold.close()
		}
	}()
	if httpAuditLegalHold != nil {
		adminCandidates = append(adminCandidates, httpAuditLegalHold.admin)
	}
	httpAuditGet, err := composeAuditGetHTTP(c, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpAuditGet.close()
		}
	}()
	if httpAuditGet != nil {
		adminCandidates = append(adminCandidates, httpAuditGet.admin)
	}
	httpAuditList, err := composeAuditListHTTP(c, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpAuditList.close()
		}
	}()
	if httpAuditList != nil {
		adminCandidates = append(adminCandidates, httpAuditList.admin)
	}
	httpAuditSearch, err := composeAuditSearchHTTP(c, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpAuditSearch.close()
		}
	}()
	if httpAuditSearch != nil {
		adminCandidates = append(adminCandidates, httpAuditSearch.admin)
	}
	httpAuditExport, err := composeAuditExportHTTP(c, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpAuditExport.close()
		}
	}()
	if httpAuditExport != nil {
		adminCandidates = append(adminCandidates, httpAuditExport.admin)
	}
	archiveHoldHTTP, err := composePrivacyArchiveHoldHTTP(c, s.httpRate, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			archiveHoldHTTP.close()
		}
	}()
	if archiveHoldHTTP != nil {
		adminCandidates = append(adminCandidates, archiveHoldHTTP.admin)
	}
	if err := composeUserAnonymizationHTTP(c, userAnonymization, s.httpRate, adminCandidates); err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			userAnonymization.closeHTTP()
		}
	}()
	managedUsers, err := s.composeManagedSCIMUsers(c, d, sessionOwner, organizationOwner, managedSCIMCreate, scimBulk)
	if err != nil {
		return err
	}
	var signupEvaluation risk.Evaluator
	if c.Passkey != nil && c.Passkey.Signup != nil {
		protected := c.Passkey.Protected.CommandCounters
		if protected == nil {
			return identity.InvalidInputError{Field: "reference_passkey_signup"}
		}
		// Anonymous authentication and protected mutations may have distinct
		// policy revisions. Bind provider-only signup assessment to its exact
		// protected policy; native reservation remains the sole attempt owner.
		protectedCounters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: protected.Policy, Keys: protected.Keys, Store: velocityCounterRouter{state: s}, Clock: time.Now, Timeout: o.RiskTimeout})
		if err != nil {
			return err
		}
		signupEvaluation, err = risk.NewEvaluator(risk.EvaluatorConfig{Policy: protected.Policy, Counters: &protectedCounters, Clock: time.Now, Timeout: o.RiskTimeout})
		if err != nil {
			return err
		}
	}
	passkeyOwner, err := composePasskey(c, d, passwordVerificationOwner, evaluator, &counters, passkeyAuthority, resetOwner, signupEvaluation, passkeySigninCaptchaNative)
	if err != nil {
		return err
	}
	if passkeyOwner != nil {
		migrationConfig.preauthIssue = true
	}
	anonymousOwner, err := composeAnonymous(c, d, evaluator, passwordVerificationOwner, anonymousSigninCaptchaNative)
	if err != nil {
		return err
	}
	httpAnonymous, err := composeAnonymousHTTP(c, anonymousOwner, httpPreAuth, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpAnonymous != nil && !retainedResetHTTP {
			httpAnonymous.close()
		}
	}()
	if anonymousOwner != nil {
		migrationConfig.preauthIssue = true
	}
	usernameOwner, err := composeUsernameSelected(c, d, evaluator, passwordVerificationOwner, usernameSigninCaptchaNative, usernameSignupCaptcha)
	if err != nil {
		return err
	}
	phoneOwner, err := composePhone(c, d, evaluator, passwordVerificationOwner, localePreferences)
	if err != nil {
		return err
	}
	phoneRemovalOwner, err := composePhoneRemoval(c, d, evaluator, passwordVerificationOwner, passwordSigninOwner, resetOwner)
	if err != nil {
		return err
	}
	phoneChangeOwner, err := composePhoneChange(c, d, evaluator, passwordVerificationOwner, passwordSigninOwner, resetOwner, localePreferences)
	if err != nil {
		return err
	}
	phoneSigninOwner, err := composePhoneSigninSelected(c, d, evaluator, phoneSigninCaptchaNative)
	if err != nil {
		return err
	}
	// Security-key lanes need every password-first owner that may offer a
	// key, so they compose after the username and verified-phone owners.
	securityKeyLanes, err := composePasswordSecurityKeyLanes(c, d, passwordSigninOwner, usernameOwner, phoneSigninOwner)
	if err != nil {
		return err
	}
	securityKeyAssertionOwner, err := composeSecurityKeyAssertion(c, d, securityKeyLanes)
	if err != nil {
		return err
	}
	securityKeyCompletionOwner, err := composeSecurityKeyCompletion(c, d, securityKeyLanes, evaluator)
	if err != nil {
		return err
	}
	migrationConfig.passwordSecurityKey = securityKeyCompletionOwner != nil
	if userAnonymization != nil {
		if err := userAnonymization.passwordMFAPrimaries.bindOwners(c, passwordSigninOwner, usernameOwner, phoneSigninOwner); err != nil {
			return err
		}
	}
	phoneOTPSigninOwner, err := composePhoneOTPSignin(c, d, otpConfig, crypto, evaluator, phoneOTPSigninCaptchaComposition{policy: s.policy, claim: func(schema string) error {
		if migrationConfig.captchaSchema != "" && migrationConfig.captchaSchema != schema {
			return identity.InvalidInputError{Field: "reference_phone_otp_signin_captcha"}
		}
		migrationConfig.captchaSchema = schema
		return migrationConfig.validateNamespaces(c.Velocity.Schema)
	}})
	if err != nil {
		return err
	}
	if phoneOTPSigninOwner != nil {
		migrationConfig.otpSigninFactors = true
	}
	phoneSignup, err := composePhoneSignup(c, d, otpConfig, crypto)
	if err != nil {
		return err
	}
	httpPhoneOTPSignin, err := composePhoneOTPSigninHTTP(c, phoneOTPSigninOwner, httpPreAuth)
	if err != nil {
		return err
	}
	httpPhoneSignin, err := composePhoneSigninHTTP(c, phoneSigninOwner, httpPreAuth)
	if err != nil {
		return err
	}
	if usernameOwner != nil && usernameOwner.totp != nil {
		migrationConfig.passwordMFA, migrationConfig.passwordTOTP = true, true
	}
	if phoneSigninOwner != nil && phoneSigninOwner.totp != nil {
		migrationConfig.passwordMFA, migrationConfig.passwordTOTP = true, true
	}
	if c.RetainSecurityKeyEnrollmentHistory && c.SecurityKeys == nil {
		return identity.InvalidInputError{Field: "reference_security_key_enrollment_history"}
	}
	if err := validateSecurityKeyStepUpRetention(c, userAnonymization != nil && userAnonymization.mfaMaterialCleanup != nil); err != nil {
		return err
	}
	securityKeyEnrollmentOwner, err := composeSecurityKeyEnrollment(c, d, passwordVerificationOwner, evaluator, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			securityKeyEnrollmentOwner.close()
		}
	}()
	if userAnonymization != nil {
		if userAnonymization.totpAbortedEnrollmentOutputCleanup != nil && mfaEnrollmentOwner != nil {
			userAnonymization.totpAbortedEnrollmentOutputOwner = mfaEnrollmentOwner.enable
		}
		retainedProofs, err := securityKeyStepUpProofEraser(c)
		if err != nil {
			return err
		}
		if err := userAnonymization.mfaMaterialCleanup.bind(mfaEnrollmentOwner, mfaOTPEnrollmentOwner, securityKeyStepUpOwner, retainedProofs); err != nil {
			return err
		}
	}
	emailOwner, err := composeEmail(c, d, evaluator, passwordVerificationOwner, passwordSigninOwner, resetOwner, mfaEnrollmentOwner, localePreferences)
	if err != nil {
		return err
	}
	if emailOwner != nil && c.Email.OTPVerification != nil {
		emailOwner.otpVerification, err = composeEmailOTPVerification(c, d, otpConfig, crypto, localePreferences)
		if err != nil {
			return err
		}
	}
	if emailOwner != nil && c.Email.OTPChange != nil {
		emailOwner.otpChange, err = composeEmailOTPChange(c, d, otpConfig, crypto, emailOwner, localePreferences)
		if err != nil {
			return err
		}
	}
	var registrationConfirmation *passwordpg.EmailVerificationRouter
	if c.HTTPRegistrationVerification != nil && usernameOwner != nil && usernameOwner.signup != nil {
		if c.HTTPRegistrationVerification.Signin {
			// Automatic confirmation-signin remains registration-profile-specific;
			// never substitute email custody for a username origin.
			return identity.InvalidInputError{Field: "reference_username_verification_signin"}
		}
		var managed *passwordpg.EmailManagementService
		if c.HTTPRegistrationVerification.ManagedAddresses {
			managed = emailOwner.verification
		}
		registrationConfirmation, err = passwordpg.NewRegistrationVerificationRouter(passwordSignupOwner, usernameOwner.signup, managed)
		if err != nil {
			return err
		}
	} else if c.HTTPRegistrationVerification != nil && c.HTTPRegistrationVerification.ManagedAddresses {
		registrationConfirmation, err = passwordpg.NewEmailVerificationRouter(passwordSignupOwner, emailOwner.verification)
		if err != nil {
			return err
		}
	}
	passwordChangeOwner, err := composePasswordChange(c, d, passwordVerificationOwner)
	if err != nil {
		return err
	}
	if userAnonymization != nil && c.UserAnonymization.EnablePasswordChangeUnclaimedInputRetirement {
		if passwordChangeOwner == nil || passwordChangeOwner.native == nil {
			return identity.InvalidInputError{Field: "reference_user_anonymization_password_change_unclaimed_input"}
		}
		userAnonymization.passwordChangeUnclaimed = passwordChangeOwner.native
	}
	if userAnonymization != nil && c.UserAnonymization.EnablePasswordChangeAbortedCustodyErasure {
		if passwordChangeOwner == nil || passwordChangeOwner.native == nil {
			return identity.InvalidInputError{Field: "reference_user_anonymization_password_change_aborted_custody"}
		}
		userAnonymization.passwordChangeAbortedCustody = passwordChangeOwner.native
	}
	mfaListingOwner, err := composeMFAListing(c, mfaEnrollmentOwner, mfaOTPEnrollmentOwner, sessionOwner, passwordTOTP)
	if err != nil {
		return err
	}
	migrationConfig.mfaEnrollment = mfaEnrollmentOwner != nil
	httpMFADisable, err := composeMFADisableHTTP(c, d, mfaEnrollmentOwner, securityKeyDisableOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpMFADisable != nil && !retainedResetHTTP {
			_ = httpMFADisable.rate.Close()
		}
	}()
	httpMFAFactorUpdate, err := composeMFAFactorUpdateHTTP(c, d, mfaEnrollmentOwner, securityKeyRemovalOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpMFAFactorUpdate != nil && !retainedResetHTTP {
			_ = httpMFAFactorUpdate.rate.Close()
		}
	}()
	httpMFARecoveryRegeneration, err := composeMFARecoveryRegenerationHTTP(c, d, mfaEnrollmentOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpMFARecoveryRegeneration != nil && !retainedResetHTTP {
			_ = httpMFARecoveryRegeneration.rate.Close()
		}
	}()
	httpMFATrustedDeviceRevoke, err := composeMFATrustedDeviceRevokeHTTP(c, d, mfaEnrollmentOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpMFATrustedDeviceRevoke != nil && !retainedResetHTTP {
			_ = httpMFATrustedDeviceRevoke.rate.Close()
		}
	}()
	httpMFAActiveStepUp, err := composeMFAActiveStepUpHTTP(c, mfaEnrollmentOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpMFAActiveStepUp != nil && !retainedResetHTTP {
			_ = httpMFAActiveStepUp.rate.Close()
		}
	}()
	httpMFAOTPActiveStepUp, err := composeMFAOTPActiveStepUpHTTP(c, mfaOTPEnrollmentOwner, s.httpRate)
	if err != nil {
		return err
	}
	httpMFASecurityKeyStepUp, err := composeMFASecurityKeyStepUpHTTP(c, securityKeyStepUpOwner, securityKeyRemovalOwner, securityKeyDisableOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpMFASecurityKeyStepUp != nil && !retainedResetHTTP {
			_ = httpMFASecurityKeyStepUp.rate.Close()
		}
	}()
	defer func() {
		if httpMFAOTPActiveStepUp != nil && !retainedResetHTTP {
			_ = httpMFAOTPActiveStepUp.rate.Close()
		}
	}()
	httpMFAEnrollment, err := composeMFAEnrollmentHTTP(c, mfaEnrollmentOwner, passwordVerificationOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpMFAEnrollment != nil && !retainedResetHTTP {
			_ = httpMFAEnrollment.rate.Close()
			if httpMFAEnrollment.verifyRate != nil {
				_ = httpMFAEnrollment.verifyRate.Close()
			}
		}
	}()
	httpPasswordVerification, err := composePasswordVerificationHTTP(c, passwordVerificationOwner, httpPreAuth, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpPasswordVerification != nil && !retainedResetHTTP {
			_ = httpPasswordVerification.rate.Close()
		}
	}()
	httpUsername, err := composeUsernameHTTP(c, usernameOwner, httpPreAuth, passwordVerificationOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpUsername != nil && !retainedResetHTTP {
			httpUsername.close()
		}
	}()
	httpPasswordChange, err := composePasswordChangeHTTP(c, passwordChangeOwner, passwordVerificationOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpPasswordChange != nil && !retainedResetHTTP {
			_ = httpPasswordChange.rate.Close()
		}
	}()
	httpFirstPassword, err := composeFirstPasswordHTTP(c, firstPasswordOwner, oauthFirstPassword, sessionOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpFirstPassword.close()
		}
	}()
	httpSession, err := composeSessionHTTP(c, sessionOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpSession != nil && !retainedResetHTTP {
			httpSession.close()
		}
	}()
	httpAccountList, err := composeAccountListHTTP(c, d, sessionOwner, httpSession)
	if err != nil {
		return err
	}
	httpProfileUpdate, err := composeProfileUpdateHTTP(c, d, sessionOwner, httpSession)
	if err != nil {
		return err
	}
	httpMFAList, err := composeMFAListHTTP(c, mfaListingOwner, sessionOwner, httpSession, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpMFAList != nil && httpMFAList.owned && !retainedResetHTTP {
			_ = httpMFAList.rate.Close()
		}
	}()
	httpEmailAddresses, err := composeEmailAddressesHTTP(c, emailOwner, sessionOwner, httpSession, httpMFAList, s.httpRate, localePreferences)
	if err != nil {
		return err
	}
	defer func() {
		if httpEmailAddresses != nil && httpEmailAddresses.owned && !retainedResetHTTP {
			_ = httpEmailAddresses.rate.Close()
		}
	}()
	httpPasskey, err := composePasskeyHTTP(c, passkeyOwner, sessionOwner, passwordVerificationOwner, httpPreAuth, s.httpRate, httpSession, httpMFAList, httpEmailAddresses)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpPasskey.close()
		}
	}()
	// Safe readers must borrow the already composed limiter, including its
	// emergency budget, rather than create a second route-local owner.
	httpAPIKey, err := composeAPIKeyHTTP(c, apiKeyOwner, s.httpRate, httpSession, httpMFAList, httpEmailAddresses, httpPasskey)
	if err != nil {
		return err
	}
	localeReadOnly, err := composeLocalePreferenceReadOnly(c, d, c.LocalePreferenceReadOnly, sessionOwner, passkeyAuthority)
	if err != nil {
		return err
	}
	httpLocalePreferences, err := composeLocalePreferencesHTTP(c, localePreferences, sessionOwner, s.httpRate, httpSession, httpMFAList, httpEmailAddresses, httpPasskey, httpAPIKey, localeReadOnly)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			httpLocalePreferences.close()
		}
	}()
	defer func() {
		if !retainedResetHTTP {
			httpAPIKey.close()
		}
	}()
	ssoProviderInventory, err := composeSSOProviderInventory(c, d, crypto, sessionOwner, organizationOwner, s.httpRate,
		ssoProviderInventoryExistingSafe(httpOrganization, directorySync, httpSession, httpMFAList, httpEmailAddresses, httpPasskey, httpAPIKey, httpLocalePreferences, managedSCIMRead))
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			ssoProviderInventory.close()
		}
	}()
	httpEmailRequests, err := composeEmailRequestsHTTP(c, emailOwner, passwordVerificationOwner, s.httpRate, httpPasswordChange, httpRegistrationVerification)
	if err != nil {
		return err
	}
	defer func() {
		if httpEmailRequests != nil && !retainedResetHTTP {
			httpEmailRequests.close()
		}
	}()
	httpPhoneRemoval, err := composePhoneRemovalHTTP(c, phoneRemovalOwner, passwordVerificationOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpPhoneRemoval != nil && !retainedResetHTTP {
			_ = httpPhoneRemoval.rate.Close()
		}
	}()
	httpEmailOTPVerification, err := composeEmailOTPVerificationHTTP(c, emailOwner, sessionOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpEmailOTPVerification != nil && !retainedResetHTTP {
			_ = httpEmailOTPVerification.rate.Close()
		}
	}()
	httpPhoneVerification, err := composePhoneVerificationHTTP(c, phoneOwner, sessionOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpPhoneVerification != nil && !retainedResetHTTP {
			_ = httpPhoneVerification.rate.Close()
		}
	}()
	httpPhoneSignup, err := composePhoneSignupHTTP(c, phoneSignup, httpPreAuth, httpPhoneVerification, sessionOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpPhoneSignup != nil && !retainedResetHTTP {
			httpPhoneSignup.close()
		}
	}()
	httpPhoneChange, err := composePhoneChangeHTTP(c, phoneChangeOwner, sessionOwner, passwordVerificationOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpPhoneChange != nil && !retainedResetHTTP {
			httpPhoneChange.close()
		}
	}()
	httpEmailOTPChange, err := composeEmailOTPChangeHTTP(c, emailOwner, sessionOwner, s.httpRate)
	if err != nil {
		return err
	}
	defer func() {
		if httpEmailOTPChange != nil && !retainedResetHTTP {
			httpEmailOTPChange.close()
		}
	}()
	signupPreauthOwner, err := composeSignupPreAuth(d.PostgreSQL, c.PasswordSignup)
	if err != nil {
		return err
	}
	if signupPreauthOwner != nil {
		migrationConfig.preauthIssue = true
	}
	passwordPreauthOwner, err := composePasswordPreAuth(d.PostgreSQL, c.PasswordSignin)
	if err != nil {
		return err
	}
	if passwordPreauthOwner != nil {
		if c.PasswordSignin.Native.Session.Schema != migrationConfig.sessionSchema {
			return identity.InvalidInputError{Field: "reference_password_preauth"}
		}
		migrationConfig.preauthIssue = true
	}
	if passwordSigninOwner != nil {
		migrationConfig.passwordSigninSchema = c.PasswordSignin.Native.Session.Schema
		_, migrationConfig.requiredSSO = referenceNativeRequiredSSOPolicy(c.PasswordSignin)
	}
	// All workers borrow one sender instance. The strictest retained policy
	// ceiling bounds the whole graph, not each independently constructed worker.
	capacity := uint8(64)
	for _, policy := range c.Delivery.Enqueue.Policies {
		if policy.SenderConcurrency < capacity {
			capacity = policy.SenderConcurrency
		}
	}
	oauthDevice, err := s.composeOAuthDevice(c, d, sessionOwner)
	if err != nil {
		return err
	}
	oauthSessionAccess, err := s.composeOAuthSessionAccess(c, d, sessionOwner, organizationOwner, profiles.oauthSessionAccess, profiles.oauthSessionAccessMembership)
	if err != nil {
		return err
	}
	if err := attachUserAnonymizationOAuthServer(c, d, profiles, userAnonymization); err != nil {
		return err
	}
	if err := attachUserAnonymizationRisk(c, d, s.config.Schema, s.policy, s.journal, s.durableStore, !s.durable, userAnonymization); err != nil {
		return err
	}
	if err := attachUserAnonymizationCapability(c, d, userAnonymization); err != nil {
		return err
	}
	if userAnonymization != nil && userAnonymization.http != nil {
		adminCandidates = append(adminCandidates, userAnonymization.http.admin)
	}
	oauthConfidentialOIDC, err := s.composeOAuthConfidentialOIDC(c, d, sessionOwner, profiles, adminCandidates)
	if err != nil {
		return err
	}
	defer func() {
		if !retainedResetHTTP {
			oauthConfidentialOIDC.closeHTTPRates()
		}
	}()
	s.features = &featureState{migrations: migrationConfig, otp: otpOwner, signin: signinOwner, reset: resetOwner, passwordSignin: passwordSigninOwner, passwordPreauth: passwordPreauthOwner, preauth: preauthOwner, delivery: deliveryOwner, sender: d.DeliverySender, timeout: o.Timeout, provider: o.ProviderVersion, deliverySlots: make(chan struct{}, int(capacity)), authorize: o.RequestKeys.Policy.Authorization, httpPreAuth: httpPreAuth, httpEmailSignin: httpEmailSignin, httpPasswordReset: httpPasswordReset, httpPasswordSignin: httpPasswordSignin}
	if signinOwner != nil {
		s.features.registerOTPConsumer("signin", true, signinOwner)
	}
	s.features.passwordSignup = passwordSignupOwner
	s.features.firstPassword = firstPasswordOwner
	if firstPasswordOwner != nil && firstPasswordOwner.keyed != nil {
		s.features.registerOTPConsumer("firstPassword", true, firstPasswordOwner.keyed)
	} else {
		s.features.registerOTPConsumer("firstPassword", firstPasswordOwner != nil, nil)
	}
	s.features.username = usernameOwner
	s.features.phone = phoneOwner
	if phoneOwner != nil {
		s.features.registerOTPConsumer("phone", true, phoneOwner.owner)
	}
	s.features.phoneRemoval = phoneRemovalOwner
	s.features.phoneChange = phoneChangeOwner
	if phoneChangeOwner != nil {
		s.features.registerOTPConsumer("phoneChange", true, phoneChangeOwner.owner)
	}
	s.features.phonePasswordReset = phonePasswordResetOwner
	if phonePasswordResetOwner != nil {
		s.features.registerOTPConsumer("phonePasswordReset", true, phonePasswordResetOwner.owner)
	}
	s.features.emailOTPReset = emailOTPReset
	if emailOTPReset != nil {
		s.features.registerOTPConsumer("emailOTPReset", true, emailOTPReset.owner)
	}
	s.features.httpEmailOTPReset = httpEmailOTPReset
	s.features.resetCaptcha = resetCaptcha != nil
	s.features.signinCaptcha = signinCaptcha != nil
	s.features.otpSigninCaptcha = profiles.otpSigninCaptcha != nil
	s.features.otpSendCaptcha = profiles.otpSendCaptcha != nil
	s.features.httpPhonePasswordReset = httpPhonePasswordReset
	phoneResetRetained = true
	s.features.httpPhoneRemoval = httpPhoneRemoval
	s.features.httpPhoneChange = httpPhoneChange
	s.features.phoneSignin = phoneSigninOwner
	s.features.phoneOTPSignin = phoneOTPSigninOwner
	if phoneOTPSigninOwner != nil && phoneOTPSigninOwner.owner != nil {
		s.features.registerOTPConsumer("phoneOTPSignin", true, phoneOTPSigninOwner.owner)
	}
	s.features.httpPhoneOTPSignin = httpPhoneOTPSignin
	s.features.httpPhoneSignin = httpPhoneSignin
	s.features.httpUsername = httpUsername
	s.features.httpPasskey = httpPasskey
	s.features.registrationConfirmation = registrationConfirmation
	s.features.verificationSignin = verificationSigninOwner
	s.features.verificationTOTP = verificationTOTP
	s.features.verificationSigninMFA = c.PasswordSignup != nil && c.PasswordSignup.VerificationSignin != nil && c.PasswordSignup.VerificationSignin.TOTP != nil
	if c.PasswordSignup != nil {
		s.features.verificationSessionLineage = c.PasswordSignup.VerificationSessionLineage
	}
	s.features.session = sessionOwner
	s.features.localePreferences = localePreferences
	s.features.retainLocalePreferenceHistory = c.RetainLocalePreferenceHistory || localePreferences != nil || localeReadOnly != nil
	s.features.auditInvestigation = auditInvestigation
	s.features.sessionTransfer = sessionTransfer
	s.features.sessionBearerIssuance = sessionBearerIssuance
	s.features.oauthDevice = oauthDevice
	s.features.oauthConfidentialOIDC = oauthConfidentialOIDC
	s.features.oauthSessionAccess = oauthSessionAccess
	s.features.oauthUserAPIKey = oauthUserAPIKey
	s.features.oauthUserAPIKeyHistorySchema = oauthUserAPIKeySchema
	s.features.oauthOrganizationAPIKey = oauthOrganizationAPIKey
	s.features.oauthOrganizationAPIKeyHistorySchema = oauthOrganizationAPIKeySchema
	s.features.socialOAuth = socialOAuthOwner
	s.features.oauthFirstPassword = oauthFirstPassword
	// Not an OTP consumer: its plan validation rejects any OTP
	// (password/postgres first_password_oauth_phase.go ValidateFeatureCommand).
	s.features.httpAccountList = httpAccountList
	s.features.httpProfileUpdate = httpProfileUpdate
	s.features.oauthProxyPreview = oauthProxyPreview
	s.features.oneTap = oneTapOwner
	s.features.enterpriseOIDC = enterpriseOIDCOwner
	s.features.enterpriseOAuth2 = enterpriseOAuth2Owner
	s.features.enterpriseSAML = enterpriseSAMLOwner
	s.features.directorySync = directorySync
	s.features.directoryUserPreviewSchema = profiles.directoryUserPreview
	s.features.directoryProviderSourceAdoption = providerSourceAdoption
	s.features.directoryProviderSourceAdoptionSchema = profiles.directoryProviderSourceAdoption
	s.features.ssoProviderUpdate = ssoProviderUpdate
	s.features.ssoDomainVerification = ssoDomainVerification
	s.features.ssoProviderCredentials = ssoProviderCredentials
	s.features.httpSSOProviderCredentials = httpSSOProviderCredentials
	s.features.ssoProviderDeletion = ssoProviderDeletion
	s.features.ssoProviderDeletionSession = ssoProviderDeletionSession
	s.features.ssoProviderDeletionSessionCache = ssoProviderDeletionSessionCache
	s.features.ssoProviderDeletionAuthorizationCache = ssoProviderDeletionAuthorizationCache
	s.features.ssoDeletionAuthorizationCacheHistory = c.SSOProviderDeletionAuthorizationCacheHistory
	s.features.ssoDeletionCacheHistory = c.SSOProviderDeletionSessionCacheHistory
	s.features.ssoProviderDeletionAudit = ssoProviderDeletionAudit
	s.features.ssoProviderDeletionOIDCCredential = ssoProviderDeletionOIDCCredential
	s.features.ssoProviderDeletionOrganization = ssoProviderDeletionOrganization
	s.features.ssoProviderDeletionSCIM = ssoProviderDeletionSCIM
	s.features.ssoProviderDeletionSCIMOrganization = ssoProviderDeletionSCIMOrganization
	s.features.ssoProviderDeletionAuthorization = ssoProviderDeletionAuthorization
	s.features.ssoProviderDeletionFinalization, err = composeSSOProviderDeletionFinalization(c.SSOProviderDeletionFinalization, s.features)
	if err != nil {
		return err
	}
	s.features.ssoDeletionFinalizationHistory = c.SSOProviderDeletionFinalizationHistory || s.features.ssoProviderDeletionFinalization != nil
	s.features.httpSSOProviderDeletion = httpSSOProviderDeletion
	s.features.ssoProviderDisable = ssoProviderDisable
	s.features.ssoProviderEnable = ssoProviderEnable
	s.features.ssoProviderRegisterOIDC = ssoProviderRegisterOIDC
	s.features.ssoProviderRegisterOAuth = ssoProviderRegisterOAuth
	s.features.ssoProviderRegisterSAML = ssoProviderRegisterSAML
	s.features.ssoEnforcementUpdate = ssoEnforcementUpdate
	s.features.ssoBreakGlassIssue = ssoBreakGlassIssue
	s.features.ssoBreakGlassConsume = ssoBreakGlassConsume
	s.features.httpSSOBreakGlassConsume = httpSSOBreakGlassConsume
	s.features.ssoProviderInventory = ssoProviderInventory
	s.features.scimBulk = scimBulk
	s.features.scimDeletionHistory = c.SCIMDeletionHistory
	s.features.scimConnectionDeletionFinalization = scimFinalization
	s.features.httpManagedSCIMRead = managedSCIMRead
	s.features.httpManagedSCIMCreate = managedSCIMCreate
	s.features.httpManagedSCIMConnectionReconcile = managedSCIMReconcile
	s.features.httpManagedSCIMUsers = managedUsers
	s.features.apiKey = apiKeyOwner
	s.features.apiKeyDeleteExpired = apiKeyDeleteExpired
	s.features.httpAPIKey = httpAPIKey
	s.features.httpAPIKeyVerify = c.HTTPAPIKeyVerify
	s.features.organization = organizationOwner
	s.features.httpOrganization = httpOrganization
	s.features.httpOrganizationMFAReads = httpOrganizationMFAReads
	s.features.httpOrganizationCookieReads = httpOrganizationCookieReads
	s.features.impersonation = impersonationOwner
	s.features.userStatusAdministration = userStatusOwner
	s.features.auditRetentionPolicyAdmin = auditRetentionPolicyAdmin
	s.features.auditPolicyHTTP = httpAuditRetentionPolicyUpdate
	s.features.auditLegalHoldAdmin = auditLegalHoldAdmin
	s.features.auditRetentionDeletion = auditRetentionDeletion
	s.features.auditLegalHoldHTTP = httpAuditLegalHold
	s.features.auditGetHTTP = httpAuditGet
	s.features.auditListHTTP = httpAuditList
	s.features.auditSearchHTTP = httpAuditSearch
	s.features.auditExportHTTP = httpAuditExport
	s.features.privacyArchiveHold = privacyArchiveHold
	s.features.archiveHoldHTTP = archiveHoldHTTP
	s.features.archiveErasureHistory = c.RetainPrivacyArchiveErasureHistory || privacyArchiveHold != nil && privacyArchiveHold.erasure != nil
	s.features.archiveHoldHistory = c.RetainPrivacyArchiveHoldHistory || privacyArchiveHold != nil || s.features.archiveErasureHistory
	s.features.globalAuthorityAdvance = globalAuthorityAdvance
	s.features.retainGlobalAuthorityAdvanceHistory = c.RetainGlobalAuthorityAdvanceHistory || globalAuthorityAdvance != nil
	s.features.retainGlobalConsumerShapeHistory = c.RetainGlobalConsumerShapeHistory || globalAuthorityAdvance != nil
	if globalAuthorityAdvance != nil && s.features.oneTap != nil {
		s.features.oneTapGlobalContract = c.GlobalAuthorityAdvance.ConsumerContracts[oneTapConsumerID]
	}
	s.features.adminSessionList = adminSessionList
	s.features.adminSessionRevoke = adminSessionRevoke
	s.features.adminAuthorization = adminAuthorization
	s.features.adminSessionRevokeAll = adminSessionRevokeAll
	s.features.adminPasswordSet = adminPasswordSet
	s.features.passwordCompromise = passwordCompromise
	s.features.adminMFAReset = adminMFAReset
	s.features.securityKeys = c.SecurityKeys != nil
	s.features.securityKeyEnrollment = securityKeyEnrollmentOwner
	if securityKeyAssertionOwner != nil {
		s.features.securityKeyAssertion = securityKeyAssertionOwner
	}
	s.features.securityKeyStepUp = securityKeyStepUpOwner
	s.features.retainSecurityKeyStepUpHistory = c.RetainSecurityKeyStepUpHistory || securityKeyStepUpOwner != nil
	s.features.securityKeyRemoval = securityKeyRemovalOwner
	s.features.retainSecurityKeyRemovalHistory = c.RetainSecurityKeyRemovalHistory || securityKeyRemovalOwner != nil
	s.features.securityKeyDisable = securityKeyDisableOwner
	s.features.retainSecurityKeyDisableHistory = c.RetainSecurityKeyDisableHistory || securityKeyDisableOwner != nil
	if securityKeyCompletionOwner != nil {
		s.features.securityKeyCompletion = securityKeyCompletionOwner
	}
	s.features.retainSecurityKeyEnrollmentHistory = c.RetainSecurityKeyEnrollmentHistory || securityKeyEnrollmentOwner != nil
	s.features.otpFactorStorage = c.installsOTPFactorStorage()
	s.features.adminMFARecoveryIssue = adminMFARecoveryIssue
	s.features.httpAdminMFARecoveryIssue = httpAdminMFARecoveryIssue
	s.features.httpAdminMFAReset = httpAdminMFAReset
	s.features.retainAdminMFARecoveryIssueHistory = c.RetainAdminMFARecoveryIssueHistory || adminMFARecoveryIssue != nil
	s.features.retainResetDeclarations = c.retainResetCompletionDeclarations()
	s.features.retainAdminMFAResetHistory = c.RetainAdminMFAResetHistory || adminMFAReset != nil || s.features.retainAdminMFARecoveryIssueHistory
	s.features.canonicalLifecycleOutboxHistory = c.CanonicalLifecycleOutboxHistory
	s.features.passwordVerification = passwordVerificationOwner
	s.features.userAnonymization = userAnonymization
	s.features.lifecycleComposition = lifecycleComposition
	s.features.selfDeletion = selfDeletion
	s.features.anonymous = anonymousOwner
	s.features.httpAnonymous = httpAnonymous
	s.features.email = emailOwner
	if emailOwner != nil && emailOwner.otpVerification != nil {
		s.features.registerOTPConsumer("email.otpVerification", true, emailOwner.otpVerification)
	}
	if emailOwner != nil && emailOwner.otpChange != nil {
		s.features.registerOTPConsumer("email.otpChange", true, emailOwner.otpChange)
	}
	s.features.passwordChange = passwordChangeOwner
	s.features.mfaEnrollment = mfaEnrollmentOwner
	s.features.mfaOTPEnrollment = mfaOTPEnrollmentOwner
	if mfaOTPEnrollmentOwner != nil {
		confirmation, err := mfaOTPEnrollmentOwner.confirmationConsumerRecoverer()
		if err != nil {
			return err
		}
		s.features.registerOTPConsumer("mfaOTPEnrollment", true, confirmation)
		s.features.registerOTPConsumer("mfaOTPEnrollment.activeIssuer", mfaOTPEnrollmentOwner.active != nil, mfaOTPEnrollmentOwner.active)
	}
	s.features.passkey = passkeyOwner
	s.features.mfaListing = mfaListingOwner
	s.features.httpPasswordVerification = httpPasswordVerification
	s.features.httpPasswordChange = httpPasswordChange
	s.features.httpFirstPassword = httpFirstPassword
	s.features.httpSession = httpSession
	s.features.signupPreauth = signupPreauthOwner
	s.features.httpPasswordSignup = httpPasswordSignup
	s.features.httpRegistrationVerification = httpRegistrationVerification
	s.features.magicRequest, s.features.magicConsume, s.features.magicPreauth, s.features.httpMagicLink = magicRequest, magicConsume, magicPreauth, httpMagicLink
	s.features.magicLinkCaptcha = magicLinkCaptchaNative != nil
	s.features.magicTOTP = magicTOTP
	s.features.passwordTOTP = passwordTOTP
	s.features.passwordTrustedDeviceUse = passwordTrustedDeviceUse
	s.features.passwordRecovery = passwordRecovery
	s.features.passwordOTP = passwordOTP
	if passwordOTP != nil {
		s.features.registerOTPConsumer("passwordOTP", true, passwordOTP)
	}
	s.features.httpMFA = httpMFA
	s.features.httpMFAEnrollment = httpMFAEnrollment
	s.features.httpMFAActiveStepUp = httpMFAActiveStepUp
	s.features.httpMFAOTPActiveStepUp = httpMFAOTPActiveStepUp
	s.features.httpMFASecurityKeyStepUp = httpMFASecurityKeyStepUp
	s.features.httpMFARecoveryRegeneration = httpMFARecoveryRegeneration
	s.features.httpMFATrustedDeviceRevoke = httpMFATrustedDeviceRevoke
	s.features.httpMFAFactorUpdate = httpMFAFactorUpdate
	s.features.httpMFADisable = httpMFADisable
	s.features.httpMFAList = httpMFAList
	s.features.httpEmailAddresses = httpEmailAddresses
	s.features.httpLocalePreferences = httpLocalePreferences
	s.features.httpEmailRequests = httpEmailRequests
	s.features.httpEmailOTPVerification = httpEmailOTPVerification
	s.features.httpPhoneVerification = httpPhoneVerification
	s.features.phoneSignup, s.features.httpPhoneSignup = phoneSignup, httpPhoneSignup
	if phoneSignup != nil && phoneSignup.verify != nil {
		s.features.registerOTPConsumer("phoneSignup.verify", true, phoneSignup.verify)
	}
	s.features.httpEmailOTPChange = httpEmailOTPChange
	userAnonymizationOTP, err := composeUserAnonymizationOTP(c, d, s.features)
	if err != nil {
		return err
	}
	s.features.userAnonymizationOTP = userAnonymizationOTP
	retainedResetHTTP = true
	checkRetained = true
	return nil
}

func providerDiscoveryOnly(c StoreConfiguration) bool {
	if c.ProviderDiscovery == nil || c.DurableAdmission == nil || c.HTTPRate == nil {
		return false
	}
	// Only the base PostgreSQL owners and migration policy may accompany this
	// profile. Reject future opt-ins too rather than silently dropping them.
	c.ProviderDiscovery = nil
	c.DurableAdmission = nil
	c.HTTPRate = nil
	c.Migrations = nil
	return reflect.ValueOf(c).IsZero()
}

// ProviderSet is the sealed selected deployment-provider owner. Copies share
// one graph; no sender, key service or native feature owner is exported.
type ProviderSet struct{ state *storeState }

// ComposeProviders consumes this graph's selected providers once, without IO,
// callbacks, migrations or goroutines. Zero/recovery-only/closed graphs deny.
func ComposeProviders(stores StoreSet) (ProviderSet, error) {
	s := stores.state
	if s == nil {
		return ProviderSet{}, identity.InvalidInputError{Field: "reference_providers"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || s.features.providers {
		return ProviderSet{}, identity.UnavailableError{}
	}
	s.features.providers = true
	return ProviderSet{state: s}, nil
}

// WorkerSet retains actual delivery workers and their concurrency ceilings.
// ProcessDeliveryOne is explicitly scheduled: construction starts no worker.
// Copies share the exact owners; indexes are fixed by ComposeWorkers input.
type WorkerSet struct {
	state    *storeState
	delivery []*deliverypg.Worker
}

// ComposeWorkers requires zero configs when delivery is unselected; otherwise
// it composes 1..128 real bounded native delivery workers from the selected
// provider and store graph. Each selected tenant must have a worker
// for the OTP provider and any independently selected phone provider. Duplicate
// tenant/provider pairs deny. Native scope and
// current authorization policy requirements are validated by the owning adapter.
// All construction is pure; unsuccessful validation leaves the stage retryable.
func ComposeWorkers(stores StoreSet, providers ProviderSet, configs ...deliverypg.WorkerConfig) (WorkerSet, error) {
	s := stores.state
	if s == nil || providers.state != s || len(configs) > 128 {
		return WorkerSet{}, identity.InvalidInputError{Field: "reference_workers"}
	}
	s.mu.Lock()
	if s.closed || s.features == nil || !s.features.providers || s.features.workers {
		s.mu.Unlock()
		return WorkerSet{}, identity.UnavailableError{}
	}
	f := s.features
	s.mu.Unlock()
	if f.delivery == nil {
		if len(configs) != 0 {
			return WorkerSet{}, identity.InvalidInputError{Field: "reference_workers"}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed || f.workers {
			return WorkerSet{}, identity.UnavailableError{}
		}
		f.workers = true
		return WorkerSet{state: s}, nil
	}
	if len(configs) == 0 {
		return WorkerSet{}, identity.InvalidInputError{Field: "reference_workers"}
	}
	workers := make([]*deliverypg.Worker, 0, len(configs))
	seen := make(map[string]map[uint64]bool, len(configs))
	for _, c := range configs {
		tenant := string(c.Scope.Request.Tenant)
		if s.tenants[tenant] == nil || seen[tenant][c.ProviderConfigVersion] {
			return WorkerSet{}, identity.InvalidInputError{Field: "reference_workers"}
		}
		if seen[tenant] == nil {
			seen[tenant] = make(map[uint64]bool)
		}
		seen[tenant][c.ProviderConfigVersion] = true
		worker, err := f.delivery.NewWorker(c, f.sender)
		if err != nil {
			return WorkerSet{}, err
		}
		workers = append(workers, worker)
	}
	if len(seen) != len(s.tenants) {
		return WorkerSet{}, identity.InvalidInputError{Field: "reference_workers"}
	}
	for tenant := range s.tenants {
		if p := f.emailOTPReset; p != nil && !seen[tenant][p.config.ProviderVersion] {
			return WorkerSet{}, identity.InvalidInputError{Field: "reference_workers"}
		}
		if n := f.organization; n != nil && n.invitations != nil && !seen[tenant][n.provider] {
			return WorkerSet{}, identity.InvalidInputError{Field: "reference_workers"}
		}
		if p := f.phonePasswordReset; p != nil && (!seen[tenant][p.provider] || !seen[tenant][p.linkProvider]) {
			return WorkerSet{}, identity.InvalidInputError{Field: "reference_workers"}
		}
		if !seen[tenant][f.provider] || f.phone != nil && !seen[tenant][f.phone.provider] || f.phoneSignup != nil && !seen[tenant][f.phoneSignup.provider] || f.phoneOTPSignin != nil && !seen[tenant][f.phoneOTPSignin.provider] || f.phoneRemoval != nil && !seen[tenant][f.phoneRemoval.provider] || f.phoneChange != nil && (!seen[tenant][f.phoneChange.provider] || !seen[tenant][f.phoneChange.noticeProvider]) {
			return WorkerSet{}, identity.InvalidInputError{Field: "reference_workers"}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || f.workers {
		return WorkerSet{}, identity.UnavailableError{}
	}
	f.workers = true
	f.deliveryWorkers = workers
	return WorkerSet{state: s, delivery: workers}, nil
}

// FeatureSet exposes only selected public workflow interfaces, never concrete
// adapter stores. Unselected workflows remain unavailable, including OTP and
// delivery in the explicit passkey-only profile.
// Initialize and RecoverVelocity remain explicit, separate startup operations.
type FeatureSet struct{ state *storeState }

// ComposeFeatures consumes the same sealed stores/providers/workers exactly
// once. A foreign graph or absent native worker fails before exposing features.
func ComposeFeatures(stores StoreSet, providers ProviderSet, workers WorkerSet) (FeatureSet, error) {
	s := stores.state
	if s == nil || providers.state != s || workers.state != s {
		return FeatureSet{}, identity.InvalidInputError{Field: "reference_features"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.workers || s.features.composed || s.features.delivery != nil && len(workers.delivery) == 0 {
		return FeatureSet{}, identity.UnavailableError{}
	}
	s.features.composed = true
	return FeatureSet{state: s}, nil
}

// Initialize registers selected delivery/OTP startup metadata in order, never
// schema, risk coverage or business effects. Readiness separately validates all
// selected native schemas. Operations remain denied until selected startup
// succeeds; exact configuration retries are supported. The selected operation
// timeout and shutdown bound it; a concurrent startup returns unavailable.
func (f FeatureSet) Initialize(ctx context.Context) error {
	w, done, err := f.state.enterFeature(ctx, false)
	if err != nil {
		return err
	}
	defer done()
	s := f.state
	s.mu.Lock()
	if s.features.ready {
		s.mu.Unlock()
		return nil
	}
	if s.features.initializing {
		s.mu.Unlock()
		return identity.UnavailableError{}
	}
	s.features.initializing = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.features.initializing = false; s.mu.Unlock() }()
	if composesContinuationOwner(s.features) {
		// Every continuation reader and completion fence reads the kernel
		// terminal and preparation command columns; without them each MFA
		// read would fail at request time, so startup refuses naming them.
		if err := mfapg.RequireContinuationKernelSchema(w, s.pool); err != nil {
			return err
		}
	}
	if owner := s.features.session; owner != nil && owner.canonicalCacheHistory {
		if err := (StoreSet{state: s}).requireCanonicalSessionCacheMigrations(w); err != nil {
			return err
		}
	}
	if owner := s.features.session; owner != nil && owner.familyCache != nil && owner.familyCache.history {
		if err := (StoreSet{state: s}).requireSessionFamilyCacheMigrations(w); err != nil {
			return err
		}
	}
	if s.features.securityKeyRemoval != nil {
		// Factor-management step-up proofs and removals wait for validated
		// target CHECKs and the removal effect table.
		if err := (StoreSet{state: s}).requireSecurityKeyRemovalMigrations(w); err != nil {
			return err
		}
	}
	if s.features.securityKeyDisable != nil {
		// Disable-purpose step-up proofs and disables wait for the cutover,
		// which leaves the canonical CHECKs admitting disable.
		if err := (StoreSet{state: s}).requireSecurityKeyDisableMigrations(w); err != nil {
			return err
		}
	}
	if s.features.retainAdminMFAResetHistory {
		if err := (StoreSet{state: s}).requireAdminMFAResetMigrations(w); err != nil {
			return err
		}
	}
	if s.features.adminMFARecoveryIssue != nil {
		if err := (StoreSet{state: s}).requireAdminMFARecoveryIssueMigrations(w); err != nil {
			return err
		}
	}
	if s.features.sessionBearerIssuance != nil {
		if err := (StoreSet{state: s}).requireSessionBearerIssuanceMigrations(w); err != nil {
			return err
		}
	}
	if s.features.firstPassword != nil {
		if err := (StoreSet{state: s}).requireFirstPasswordMigrations(w); err != nil {
			return err
		}
	}
	if s.features.oauthFirstPassword != nil {
		if err := (StoreSet{state: s}).requireOAuthFirstPasswordMigrations(w); err != nil {
			return err
		}
	}
	if s.features.adminPasswordSet != nil {
		if err := (StoreSet{state: s}).requireAdminPasswordSetMigrations(w); err != nil {
			return err
		}
	}
	if (StoreSet{state: s}).credentialCompromiseSelected() {
		if err := (StoreSet{state: s}).requireCredentialCompromiseMigrations(w); err != nil {
			return err
		}
	}
	if s.features.ssoProviderDeletionSession != nil {
		if err := (StoreSet{state: s}).requireSSOProviderDeletionSessionMigrations(w); err != nil {
			return err
		}
	}
	if s.features.ssoDeletionCacheHistory {
		if err := (StoreSet{state: s}).requireSSOProviderDeletionSessionCacheMigrations(w); err != nil {
			return err
		}
	}
	if s.features.ssoProviderDeletionOIDCCredential != nil {
		if err := (StoreSet{state: s}).requireSSOProviderDeletionOIDCCredentialMigrations(w); err != nil {
			return err
		}
	}
	if s.features.ssoDeletionFinalizationHistory {
		if err := (StoreSet{state: s}).requireSSOProviderDeletionFinalizationMigrations(w); err != nil {
			return err
		}
	}
	if s.features.ssoProviderDeletionAudit != nil {
		if err := (StoreSet{state: s}).requireSSOProviderDeletionAuditMigrations(w); err != nil {
			return err
		}
	}
	if s.features.ssoProviderDeletionSCIM != nil {
		if err := (StoreSet{state: s}).requireSSOProviderDeletionSCIMMigrations(w); err != nil {
			return err
		}
	}
	if s.features.ssoProviderDeletionSCIMOrganization != nil {
		if err := (StoreSet{state: s}).requireSSOProviderDeletionSCIMOrganizationMigrations(w); err != nil {
			return err
		}
	}
	if s.features.ssoProviderDeletionOrganization != nil {
		if err := (StoreSet{state: s}).requireSSOProviderDeletionOrganizationMigrations(w); err != nil {
			return err
		}
	}
	if s.features.ssoProviderDeletionAuthorization != nil {
		if err := (StoreSet{state: s}).requireSSOProviderDeletionAuthorizationMigrations(w); err != nil {
			return err
		}
	}
	if s.features.ssoDeletionAuthorizationCacheHistory {
		if err := (StoreSet{state: s}).requireSSOProviderDeletionAuthorizationCacheMigrations(w); err != nil {
			return err
		}
	}
	if s.features.organization != nil && s.features.organization.roleProjection {
		if err := (StoreSet{state: s}).requireOrganizationRoleProjectionMigrations(w); err != nil {
			return err
		}
	}
	if err := (StoreSet{state: s}).requireOrganizationFieldsMigrations(w); err != nil {
		return err
	}
	if err := (StoreSet{state: s}).requireOrganizationTeamFieldsMigrations(w); err != nil {
		return err
	}
	if s.features.userAnonymization != nil {
		if err := (StoreSet{state: s}).requireUserAnonymizationMigrations(w); err != nil {
			return err
		}
	}
	if s.features.retainResetDeclarations {
		if err := kernel.RequireResetCompletionDeclarationRetention(w, s.pool); err != nil {
			return err
		}
	}
	if s.features.globalAuthorityAdvance != nil {
		if err := (StoreSet{state: s}).checkGlobalAuthorityAdvanceStartup(w); err != nil {
			return err
		}
	}
	if err := (StoreSet{state: s}).requireSCIMDeletionMigrations(w); err != nil {
		return err
	}
	if err := (StoreSet{state: s}).requireDirectoryUserPreviewMigrations(w); err != nil {
		return err
	}
	if err := (StoreSet{state: s}).requireDirectoryInventoryMigrations(w); err != nil {
		return err
	}
	if err := (StoreSet{state: s}).requireDirectorySourcePassGroupWithdrawalSchema(w); err != nil {
		return err
	}
	if s.features.session != nil && s.features.session.selfRevokeSet != nil {
		if err := (StoreSet{state: s}).requireSessionRevokeSetMigration(w); err != nil {
			return err
		}
	}
	if owner := s.features.mfaEnrollment; owner != nil && owner.revoke != nil {
		if err := (StoreSet{state: s}).requireMFATrustedDeviceRevocationMigrations(w); err != nil {
			return err
		}
	}
	if owner := s.features.oauthWorkload; owner != nil {
		if err := owner.initialize(w, StoreSet{state: s}); err != nil {
			return err
		}
	}
	if owner := s.features.oauthDevice; owner != nil {
		if err := owner.initialize(w, StoreSet{state: s}); err != nil {
			return err
		}
	}
	if s.features.oauthConfidentialOIDC != nil {
		if err := (StoreSet{state: s}).requireOAuthConfidentialOIDCMigrations(w); err != nil {
			return err
		}
		if err := s.features.oauthConfidentialOIDC.registration.checkReadiness(w); err != nil {
			return err
		}
	}
	if s.features.oauthSessionAccess != nil {
		if err := (StoreSet{state: s}).requireOAuthSessionAccessMigrations(w); err != nil {
			return err
		}
	}
	if owner := s.features.oauthUserAPIKey; owner != nil {
		if err := (StoreSet{state: s}).requireOAuthUserAPIKeyExchangeMigrations(w); err != nil {
			return err
		}
		if err := owner.check(w); err != nil {
			return err
		}
	}
	if owner := s.features.oauthOrganizationAPIKey; owner != nil {
		if err := (StoreSet{state: s}).requireOAuthOrganizationAPIKeyExchangeMigrations(w); err != nil {
			return err
		}
		if err := owner.check(w); err != nil {
			return err
		}
	}
	if s.features.delivery != nil {
		if err := s.features.delivery.Initialize(w); err != nil {
			return err
		}
	}
	if s.features.otp != nil {
		if err := s.features.otp.Initialize(w); err != nil {
			return err
		}
	}
	if owner := s.features.firstPassword; owner != nil {
		if err := owner.issuer.Initialize(w); err != nil {
			return err
		}
	}
	if p := s.features.phoneOTPSignin; p != nil {
		if err := p.owner.Initialize(w); err != nil {
			return err
		}
	}
	if p := s.features.phoneSignup; p != nil {
		if err := p.send.Initialize(w); err != nil {
			return err
		}
	}
	if s.features.phone != nil {
		if err := s.features.phone.owner.Initialize(w); err != nil {
			return err
		}
	}
	if s.features.phoneChange != nil {
		if err := s.features.phoneChange.owner.Initialize(w); err != nil {
			return err
		}
	}
	if s.features.phonePasswordReset != nil {
		if s.features.phonePasswordReset.preparationProvenance {
			if err := (StoreSet{state: s}).requirePhoneResetRequestProvenanceStorage(w); err != nil {
				return err
			}
		}
		if s.features.phonePasswordReset.suppression {
			if err := s.features.phonePasswordReset.request.CheckSuppressionStorage(w); err != nil {
				return err
			}
		}
		tenants := make([]string, 0, len(s.tenants))
		for tenant := range s.tenants {
			tenants = append(tenants, tenant)
		}
		if err := requirePhoneResetSendLimitedPolicy(w, s.features.phonePasswordReset, s.features.httpPhonePasswordReset, tenants); err != nil {
			return err
		}
		if err := s.features.phonePasswordReset.sms.Initialize(w, s.pool); err != nil {
			return err
		}
	}
	if p := s.features.emailOTPReset; p != nil && p.config.MigrationPhase == EmailOTPResetValidate {
		if err := (StoreSet{state: s}).requireEmailOTPResetMigrations(w); err != nil {
			return err
		}
		if err := p.owner.Initialize(w); err != nil {
			return err
		}
	}
	if e := s.features.email; e != nil && e.otpVerification != nil {
		if err := e.otpVerification.Initialize(w); err != nil {
			return err
		}
	}
	if e := s.features.email; e != nil && e.otpChange != nil {
		if err := e.otpChange.Initialize(w); err != nil {
			return err
		}
	}
	if otp := s.features.passwordOTP; otp != nil {
		if otp.state == nil || otp.state() == nil {
			return invalidPasswordOTPCompletion()
		}
		if err := otp.state().sender.config.Issuance.Initialize(w, s.pool); err != nil {
			return err
		}
	}
	if enrollment := s.features.mfaOTPEnrollment; enrollment != nil {
		if enrollment.replacement != nil {
			if err := (StoreSet{state: s}).requireMFAOTPReplacementMigrations(w); err != nil {
				return err
			}
		}
		if err := enrollment.issuer.Initialize(w, s.pool); err != nil {
			return err
		}
		if enrollment.replacement != nil {
			if err := enrollment.replacement.issuer.Initialize(w, s.pool); err != nil {
				return err
			}
		}
		if enrollment.activeIssuer != nil {
			if err := enrollment.activeIssuer.Initialize(w, s.pool); err != nil {
				return err
			}
		}
	}
	if owner := s.features.apiKeyStorage(); owner != nil {
		if owner.deletion != nil {
			if err := owner.deletion.CheckSchema(w); err != nil {
				return err
			}
		}
		if owner.archive != nil {
			if err := owner.archive.CheckSchema(w); err != nil {
				return err
			}
		}
		for _, tenant := range s.features.migrations.tenants {
			if err := owner.native.InitializeConfiguration(w, tenant); err != nil {
				var conflict identity.ConflictError
				if !errors.As(err, &conflict) {
					return err
				}
				if err := owner.native.CheckConfiguration(w, tenant); err != nil {
					return err
				}
			}
			if owner.legacy {
				if err := owner.native.InitializeLegacyConfiguration(w, tenant); err != nil {
					var conflict identity.ConflictError
					if !errors.As(err, &conflict) {
						return err
					}
					if err := owner.native.CheckLegacyConfiguration(w, tenant); err != nil {
						return err
					}
				}
			}
		}
	}
	var apiKeyCacheOwner *apiKeyValkeyState
	if owner := s.features.apiKey; owner != nil {
		apiKeyCacheOwner = owner.valkey
	}
	apiKeyCache, err := apiKeyCacheOwner.initialize(w)
	if err != nil {
		return err
	}
	var apiKeyCachePublished bool
	defer func() {
		if !apiKeyCachePublished {
			apiKeyCache.Close()
		}
	}()
	var cacheOwner *sessionCacheState
	if owner := s.features.session; owner != nil {
		cacheOwner = owner.cache
	}
	cache, err := cacheOwner.initialize(w)
	if err != nil {
		return err
	}
	var cacheCleanup *userAnonymizationSessionCacheState
	var cacheWorker *sessionpg.AnonymizedSessionCacheInvalidator
	var cacheCompletion *sessionpg.AnonymizedSessionCacheCompletion
	var cacheApplication *kernel.UserAnonymizeSessionCacheApplication
	if n := s.features.userAnonymization; n != nil && n.sessionCacheCleanup != nil {
		cacheCleanup = n.sessionCacheCleanup
		cacheWorker, err = sessionpg.NewAnonymizedSessionCacheInvalidator(s.pool, cacheCleanup.repository, cacheCleanup.contract, cacheCleanup.retention, cache)
		if err != nil {
			cache.Close()
			return err
		}
		if cacheCleanup.signing != nil {
			cacheCompletion, err = sessionpg.NewAnonymizedSessionCacheCompletion(cacheWorker, *cacheCleanup.signing)
			if err != nil {
				cache.Close()
				return err
			}
		}
		if cacheCleanup.applyToOwner {
			cacheApplication, err = kernel.NewUserAnonymizeSessionCacheApplication(s.pool, kernel.UserAnonymizeSessionCacheApplicationConfig{
				ConsumerContract: cacheCleanup.contract, RetentionPolicyVersion: cacheCleanup.retention,
				MaximumDuration: cacheCleanup.repository.MaximumDuration, Completion: cacheCompletion,
			})
			if err != nil {
				cache.Close()
				return err
			}
		}
	}
	// Capability issuance stays refused until the primary's privacy mode is
	// fixed, once, from the schema this startup verified.
	if err := kernel.ResolveIssuancePrivacy(w, s.pool); err != nil {
		cache.Close()
		return err
	}
	// Last, once every check passed and before any feature serves, every
	// graph records what it composes, so the never-composed absence proof
	// never closes a consumer this graph composes.
	if s.features.lifecycleComposition != nil {
		if err := (StoreSet{state: s}).recordUserAnonymizationComposition(w); err != nil {
			cache.Close()
			return err
		}
	}
	s.mu.Lock()
	if err := w.Err(); err != nil {
		s.mu.Unlock()
		cache.Close()
		return err
	}
	if s.closed {
		s.mu.Unlock()
		cache.Close()
		return identity.UnavailableError{}
	}
	if cacheOwner != nil {
		cacheOwner.native = cache
	}
	if apiKeyCacheOwner != nil {
		apiKeyCacheOwner.native = apiKeyCache
		apiKeyCachePublished = true
	}
	if cacheCleanup != nil {
		cacheCleanup.worker = cacheWorker
		cacheCleanup.completion = cacheCompletion
		cacheCleanup.application = cacheApplication
	}
	s.features.ready = true
	s.mu.Unlock()
	return nil
}

// OTP returns the public Send interface for the selected graph. The handle may
// be retained before startup, but every call checks startup, tenant and lifetime.
// Close permanently denies even terminal replay through this graph.
func (f FeatureSet) OTP() (otp.Service, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_otp"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.otp == nil {
		return nil, identity.UnavailableError{}
	}
	return composedOTP{state: s}, nil
}

type composedOTP struct{ state *storeState }

func (f composedOTP) Send(ctx context.Context, r otp.SendRequest) (otp.SendResult, error) {
	w, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return otp.SendResult{}, err
	}
	defer done()
	if f.state.tenants[string(r.TenantID)] == nil {
		return otp.SendResult{}, identity.UnavailableError{}
	}
	// Never discard the native result on cancellation: committed or unknown
	// outcomes must retain the original correlation and recovery semantics.
	return f.state.features.otp.Send(w, r)
}

// KeyedSendReplay forwards the native read-only committed-replay probe, so the
// HTTP send route skips only its destination bucket for an exact replay of a
// committed send. It never writes; every refusal means "charge normally".
func (f composedOTP) KeyedSendReplay(ctx context.Context, r otp.SendRequest) (bool, error) {
	w, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return false, err
	}
	defer done()
	if f.state.features.otp == nil || f.state.tenants[string(r.TenantID)] == nil {
		return false, identity.UnavailableError{}
	}
	return f.state.features.otp.KeyedSendReplay(w, r)
}

// SendWithLocales preserves the native per-request delivery locale port on the
// public OTP handle. Negotiation belongs to the caller; native Send owns locale
// validation, retained delivery, retry identity and ambiguous outcomes.
func (f composedOTP) SendWithLocales(ctx context.Context, r otp.SendRequest, locales []string) (otp.SendResult, error) {
	w, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return otp.SendResult{}, err
	}
	defer done()
	if f.state.features.otp == nil || f.state.tenants[string(r.TenantID)] == nil {
		return otp.SendResult{}, identity.UnavailableError{}
	}
	return f.state.features.otp.SendWithLocales(w, r, locales)
}

// ProcessDeliveryOne performs one selected native worker step. No polling loop
// or automatic retry is created. Startup and shutdown apply to retained handles;
// the original native result preserves unknown sends and committed checkpoints.
func (w WorkerSet) ProcessDeliveryOne(ctx context.Context, index int) (delivery.ProcessResult, error) {
	bounded, worker, done, err := w.enterDeliveryWorker(ctx, index)
	if err != nil {
		return delivery.ProcessResult{}, err
	}
	defer done()
	return worker.ProcessOne(bounded)
}

func (s *storeState) enterFeature(ctx context.Context, ready bool) (context.Context, func(), error) {
	if ctx == nil || s == nil {
		return nil, nil, identity.InvalidInputError{Field: "reference_feature"}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	if s.closed || s.features == nil || !s.features.composed || ready && !s.features.ready {
		s.mu.Unlock()
		return nil, nil, identity.UnavailableError{}
	}
	if s.active == 0 {
		s.drained = make(chan struct{})
	}
	s.active++
	s.mu.Unlock()
	bounded, cancel := context.WithTimeout(ctx, s.features.timeout)
	stop := context.AfterFunc(s.lifetime, cancel)
	return bounded, func() {
		stop()
		cancel()
		s.mu.Lock()
		s.active--
		if s.active == 0 {
			close(s.drained)
		}
		s.mu.Unlock()
	}, nil
}

func (OTPSendConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OTPSendConfiguration(redacted)")
}
func (DeliveryConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.DeliveryConfiguration(redacted)")
}
func (OTPSendConfiguration) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (OTPSendConfiguration) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (DeliveryConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (DeliveryConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

func (ProviderSet) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ProviderSet(redacted)")
}
func (WorkerSet) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.WorkerSet(redacted)")
}
func (FeatureSet) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.FeatureSet(redacted)")
}
func (ProviderSet) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (ProviderSet) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (WorkerSet) MarshalJSON() ([]byte, error)   { return nil, risk.ErrSensitiveSerialization }
func (WorkerSet) MarshalText() ([]byte, error)   { return nil, risk.ErrSensitiveSerialization }
func (FeatureSet) MarshalJSON() ([]byte, error)  { return nil, risk.ErrSensitiveSerialization }
func (FeatureSet) MarshalText() ([]byte, error)  { return nil, risk.ErrSensitiveSerialization }
