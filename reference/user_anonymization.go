package reference

import (
	"context"
	"fmt"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	passkeypg "github.com/faustbrian/go-passkey/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	ssopg "github.com/faustbrian/go-sso/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// UserAnonymizationConfiguration supplies policy selection and the exact durable
// cleanup manifest. The graph supplies real password, MFA, passkey, authorization,
// audit and outbox owners. Selecting it never completes or runs any cleanup.
type UserAnonymizationConfiguration struct {
	PolicyID string
	// SettlementSubject is the service-account subject the settlement sweep
	// acts as; the admission policy must allow it identity.user.anonymize-settle
	// on identity.user in each tenant. Required: user anonymization always
	// composes settlement.
	SettlementSubject      authorization.SubjectID
	Audience               string
	ProofMaximumAge        time.Duration
	RetentionPolicyVersion uint64
	MaximumCascadeDuration time.Duration
	ConsumerContracts      map[string]kernel.StatusConsumerContract
	// EnablePendingStatus selects the authorized, read-only Go status view and
	// its base owner-application history. It enables no routes or workers.
	EnablePendingStatus bool
	// EnableSessionPayloadSweep exposes only the native session payload worker.
	// It requires Session.RotationHistory and does not start background work.
	EnableSessionPayloadSweep bool
	// EnableAccountMemberSweep exposes the direct-Go account member worker.
	// It requires Session.AccountSetAnonymizationHistory, not account switching.
	EnableAccountMemberSweep bool
	// EnableLastLoginMethodSweep exposes the bounded native preference cleaner.
	// It requires Session.LastLoginMethodHistory, not preference tracking.
	EnableLastLoginMethodSweep bool
	// EnableUpdateSnapshotSweep exposes bounded removal of committed update
	// snapshots. It requires Session.UpdateSnapshotAnonymizationHistory.
	EnableUpdateSnapshotSweep bool
	// EnableRotationSnapshotSweep exposes bounded removal of committed
	// rotation snapshots. It requires Session.RotationSnapshotAnonymizationHistory.
	EnableRotationSnapshotSweep bool
	// EnableOrganizationSelectionSweep exposes bounded removal of retained
	// organization-selection snapshots without enabling organization selection.
	EnableOrganizationSelectionSweep bool
	// EnableSSORecoverySessionSweep exposes bounded removal of recovery-only
	// payloads. It requires retained SSO recovery disposition history.
	EnableSSORecoverySessionSweep bool
	// EnableSSOPreAuthSweep removes eligible SSO recovery browser data without
	// selecting any browser issuance or redemption service.
	EnableSSOPreAuthSweep bool
	// SessionCompletion exposes the exact PostgreSQL session acknowledgement.
	// All eight native cleanup workers must also be selected. No routes or
	// background work are enabled.
	SessionCompletion *UserAnonymizationSessionCompletionConfig
	// OTPCompletion selects the identity/otp consumer. Startup refuses it
	// unless every composed OTP consuming owner can be recovered.
	OTPCompletion *UserAnonymizationOTPCompletionConfig
	// EnableSessionCacheInvalidation selects bounded invalidation of the
	// existing Session.Cache projection. It starts no jobs or HTTP routes.
	EnableSessionCacheInvalidation bool
	// SessionCacheAcknowledgement separately selects durable signed evidence
	// after the enabled cache invalidator has confirmed all exact targets.
	SessionCacheAcknowledgement *sessionpg.SessionCacheAnonymizationCompletionConfiguration
	// EnableSessionCacheOwnerApplication lets trusted dispatch record the signed
	// Valkey acknowledgement with the identity owner. It requires the selected
	// cache acknowledgement and does not finalize the account.
	EnableSessionCacheOwnerApplication bool
	// EnableEmailOwnerApplication lets EmailLifecycleCheckpoints workers record
	// the native identity/email checkpoint in the owner's applications and
	// selects the shared owner-application chain. It is implied whenever any
	// other owner application is composed, because settlement needs every
	// frozen consumer's application; it cannot be left off with them.
	EnableEmailOwnerApplication bool
	// EnablePhoneOwnerApplication does the same for PhoneLifecycleCheckpoints
	// workers and identity/phone, and is implied with the chain the same way.
	EnablePhoneOwnerApplication bool
	// RetainLocalePreferenceHistory selects the locale anonymization migrations
	// without enabling its worker. Ordinary locale history must also be selected.
	RetainLocalePreferenceHistory bool
	// RetainLocaleOwnerApplicationHistory selects the owner's application
	// migrations without enabling locale recording or any cache worker.
	RetainLocaleOwnerApplicationHistory bool
	// LocalePreferences selects the trusted native locale cleanup worker and
	// its history. It adds no routes or automatic dispatch.
	LocalePreferences *UserAnonymizationLocalePreferenceConfig
	// ImpersonationReasons selects the trusted identity/impersonation reason
	// erasure worker and its history. It requires the impersonation store and
	// installs the full v1-v13 impersonation chain. It adds no routes; the
	// deployment runs its Resume pass on a bounded schedule.
	ImpersonationReasons *UserAnonymizationImpersonationReasonConfig
	// OAuth selects the trusted identity/oauth custody erasure worker, its
	// owner application and its history. It is required whenever SocialOAuth
	// is composed, needs unlink revocation history, and adds no routes or
	// automatic dispatch.
	OAuth *UserAnonymizationOAuthConfig
	// OneTap selects the trusted identity/oauth/onetap link-custody erasure
	// worker, its owner application and its history. It is required whenever
	// One Tap is composed, and adds no routes or automatic dispatch.
	OneTap *UserAnonymizationOneTapConfig
	// OAuthServer selects the oauth-server and oauth-server/oidc consumers,
	// their owner applications and their histories. It is required whenever
	// an OAuth server schema is composed, a retained user API-key exchange
	// history included, and adds no routes or automatic dispatch.
	OAuthServer *UserAnonymizationOAuthServerConfig
	// Risk selects the identity/risk consumer, its owner application and its
	// checkpoint history. The risk store is always composed, so it is
	// required whenever UserAnonymization is selected. It adds no routes or
	// automatic dispatch.
	Risk *UserAnonymizationRiskConfig
	// WebAuthn selects the trusted webauthn consumer worker, its owner
	// application and its history. It is required whenever a WebAuthn store
	// is composed (Passkey or SecurityKeys) and refused otherwise; it adds no
	// routes or automatic dispatch.
	WebAuthn *UserAnonymizationWebAuthnConfig
	// Passkey selects the trusted passkey consumer worker, its owner
	// application and its history. It is required whenever a Passkey store
	// is composed and refused otherwise; it adds no routes or automatic
	// dispatch.
	Passkey *UserAnonymizationPasskeyConfig
	// Capability selects the capability/postgres consumer, its owner
	// application and its checkpoint and index histories. It is required
	// whenever a capability-issuing feature (the identity_capability history)
	// is composed, refused otherwise, and adds no routes or automatic
	// dispatch.
	Capability *UserAnonymizationCapabilityConfig
	// OAuthProxy selects the trusted identity/oauth/proxy worker, its owner
	// application and its history. It is required whenever OAuthProxyPreview
	// is composed: applied when the preview retains account associations,
	// not-applicable when it keeps no user-keyed proxy state.
	OAuthProxy *UserAnonymizationOAuthConfig
	// SSO selects the sso consumer's worker, its owner application and its
	// history. It is required exactly when an enterprise SSO feature is
	// composed and adds no routes or automatic dispatch.
	SSO *UserAnonymizationSSOConfig
	// APIKey selects the identity/apikey and identity/apikey/valkey consumer
	// and its owner applications. It is required whenever HTTPAPIKeyDeleteExpired
	// is composed, the only key graph that admits the password MFA user
	// anonymization needs; a self-service APIKey graph refuses MFA and so
	// cannot select anonymization. It adds no routes or automatic dispatch.
	APIKey *UserAnonymizationAPIKeyConfig
	// Authorization holds the authorization and authorization/valkey
	// consumers' evidence keys. It is required: authorization is always
	// composed, so every cascade stays pending on it without its owner.
	Authorization *UserAnonymizationAuthorizationConfig
	// Audit holds the audit consumer's evidence keys. It is required: the
	// audit store is always composed. The identity primary needs go-audit's
	// FreeTextPrivilegeSQL eraser grant and UserAnonymizeAuditPrivilegeSQL.
	Audit *UserAnonymizationAuditConfig
	// RetainQueuedDeliveryHistory keeps the native migrations selected
	// without making the queued delivery worker available.
	RetainQueuedDeliveryHistory bool
	// RetainExpiredDeliveryHistory keeps the native expiry index and its
	// predecessor histories selected without enabling expiry erasure.
	RetainExpiredDeliveryHistory bool
	// QueuedDelivery selects bounded native erasure for trusted dispatch.
	// It adds no routes, background work or delivery acknowledgement.
	QueuedDelivery *UserAnonymizationQueuedDeliveryConfig
	// DeliveryCompletion selects the identity/delivery acknowledgement and its
	// owner application on the queued delivery worker. It requires
	// QueuedDelivery with every eraser the composed flows need.
	DeliveryCompletion *UserAnonymizationDeliveryCompletionConfig
	// EnablePasswordChangeOutputSweep selects trusted Go dispatch for committed
	// keyed password-change output. It enables no routes or background work.
	EnablePasswordChangeOutputSweep bool
	// RetainPasswordChangeOutputSweepHistory keeps the cleanup migrations
	// selected after dispatch is disabled. It does not expose a worker.
	RetainPasswordChangeOutputSweepHistory bool
	// EnablePasswordChangeOutputDurableProgress selects cursor persistence for
	// the explicitly enabled password-change output worker. It does not change
	// the compatibility Sweep, add a route, or acknowledge the consumer.
	EnablePasswordChangeOutputDurableProgress bool
	// RetainPasswordChangeOutputDurableProgressHistory keeps installed progress
	// and its predecessor migrations without selecting durable dispatch.
	RetainPasswordChangeOutputDurableProgressHistory bool
	// EnablePasswordChangeInputSweep selects trusted Go disposal of committed
	// keyed password-change input. It starts no jobs and adds no HTTP routes.
	EnablePasswordChangeInputSweep bool
	// RetainPasswordChangeInputSweepHistory keeps the shared request-key and
	// origin-index histories without enabling dispatch.
	RetainPasswordChangeInputSweepHistory bool
	// EnablePasswordChangeUnclaimedInputRetirement selects trusted exact
	// retirement of a prepared change that has no execution claim.
	EnablePasswordChangeUnclaimedInputRetirement bool
	// RetainPasswordChangeUnclaimedInputRetirementHistory keeps the installed
	// refusal guards without exposing the exact retirement worker.
	RetainPasswordChangeUnclaimedInputRetirementHistory bool
	// EnablePasswordChangeAbortedCustodyErasure selects trusted exact
	// erasure of input and output after an unattached audited noncommit.
	EnablePasswordChangeAbortedCustodyErasure bool
	// RetainPasswordChangeAbortedCustodyErasureHistory keeps installed
	// erasure guards without selecting the worker.
	RetainPasswordChangeAbortedCustodyErasureHistory bool
	// EnablePasswordChangeAbortedCustodyDiscovery allows the exact eraser to
	// find retained originals. Select aborted erasure and install the shared
	// input observation fence and index. No scan or background job is started.
	EnablePasswordChangeAbortedCustodyDiscovery bool
	// EnablePasswordChangeUnclaimedInputDiscovery allows the exact retirement
	// worker to find original IDs. Select retirement and install both native
	// observation phases beforehand. This does not start a scan or job.
	EnablePasswordChangeUnclaimedInputDiscovery bool
	// RetainPasswordChangeUnclaimedInputDiscoveryHistory keeps the observation
	// fence and index in the catalog without enabling discovery or retirement.
	RetainPasswordChangeUnclaimedInputDiscoveryHistory bool
	// EnablePasswordResetCompletionOutputSweep selects trusted Go disposal of
	// generated output from committed email resets. It adds no route or job.
	EnablePasswordResetCompletionOutputSweep bool
	// RetainPasswordResetCompletionOutputSweepHistory keeps the optional reset
	// output schema and native origin index without selecting dispatch.
	RetainPasswordResetCompletionOutputSweepHistory bool
	// EnablePasswordResetCompletionOutputDurableProgress selects persisted
	// progress for the explicitly enabled email reset-completion output worker.
	// It does not change Sweep, select phone/request cleanup or acknowledge Password.
	EnablePasswordResetCompletionOutputDurableProgress bool
	// RetainPasswordResetCompletionOutputDurableProgressHistory keeps installed
	// progress and its predecessor migrations without selecting durable dispatch.
	RetainPasswordResetCompletionOutputDurableProgressHistory bool
	// EnablePasswordResetRequestOutputSweep selects trusted Go disposal of
	// generated output from committed native email-reset requests. No route or
	// job is enabled, and queued delivery is a separate owner.
	EnablePasswordResetRequestOutputSweep bool
	// RetainPasswordResetRequestOutputSweepHistory preserves the native guard
	// and origin index without enabling dispatch. Keep PasswordReset selected
	// for migration history and original replay; its HTTP routes are optional.
	RetainPasswordResetRequestOutputSweepHistory bool
	// EnablePasswordResetRequestOutputDurableProgress selects persisted progress
	// for the enabled email reset-request output worker, not queued delivery.
	EnablePasswordResetRequestOutputDurableProgress bool
	// RetainPasswordResetRequestOutputDurableProgressHistory keeps installed
	// progress and prerequisites without selecting durable dispatch.
	RetainPasswordResetRequestOutputDurableProgressHistory bool
	// EnablePhonePasswordResetCompletionOutputSweep selects only trusted Go
	// disposal of generated output from committed native phone resets.
	EnablePhonePasswordResetCompletionOutputSweep bool
	// RetainPhonePasswordResetCompletionOutputSweepHistory preserves the
	// phone disposal schema and origin index without selecting dispatch.
	RetainPhonePasswordResetCompletionOutputSweepHistory bool
	// EnablePhoneResetCompletionOutputDurableProgress selects persisted progress
	// for the explicitly enabled phone reset-completion output worker. It does
	// not change Sweep, select email/request cleanup or acknowledge Password.
	EnablePhoneResetCompletionOutputDurableProgress bool
	// RetainPhoneResetCompletionOutputDurableProgressHistory keeps installed
	// progress and its predecessor migrations without selecting durable dispatch.
	RetainPhoneResetCompletionOutputDurableProgressHistory bool
	// EnablePhonePasswordResetRequestOutputSweep selects only trusted Go
	// disposal of original keyed phone-reset request generated output.
	EnablePhonePasswordResetRequestOutputSweep bool
	// RetainPhonePasswordResetRequestOutputSweepHistory keeps its exact native
	// index/guard and immutable predecessor histories without exposing dispatch.
	// Keep PhonePasswordReset selected for original code-free recovery.
	RetainPhonePasswordResetRequestOutputSweepHistory bool
	// EnablePhoneResetRequestOutputDurableProgress selects resumable progress
	// for the enabled phone reset-request output worker; Sweep is unchanged.
	EnablePhoneResetRequestOutputDurableProgress bool
	// RetainPhoneResetRequestOutputDurableProgressHistory keeps installed
	// progress and prerequisites without selecting durable dispatch.
	RetainPhoneResetRequestOutputDurableProgressHistory bool
	// EnablePhonePasswordResetRequestInputSweep selects trusted Go disposal of
	// exact keyed phone-reset inputs, independently of generated output disposal.
	EnablePhonePasswordResetRequestInputSweep bool
	// RetainPhonePasswordResetRequestInputSweepHistory retains all required
	// native history without enabling the input worker.
	RetainPhonePasswordResetRequestInputSweepHistory bool
	// EnablePhonePasswordResetRequestHistoricalInputRetirement selects trusted
	// Go dispatch for one exact original after all phone request writers have
	// adopted provenance and the native cutoff and retirement are installed.
	EnablePhonePasswordResetRequestHistoricalInputRetirement bool
	// RetainPhonePasswordResetRequestHistoricalInputRetirementHistory keeps the
	// irreversible native cutoff and retirement history without selecting a worker.
	RetainPhonePasswordResetRequestHistoricalInputRetirementHistory bool
	// EnablePhonePasswordResetRequestHistoricalInputDiscovery adds bounded
	// discovery to the selected exact historical retirement worker.
	EnablePhonePasswordResetRequestHistoricalInputDiscovery bool
	// RetainPhonePasswordResetRequestHistoricalInputDiscoveryHistory keeps the
	// installed discovery index history without enabling discovery.
	RetainPhonePasswordResetRequestHistoricalInputDiscoveryHistory bool
	// EnablePhonePasswordResetRequestModernInputRetirement selects trusted Go
	// observation and exact retirement of provenanced, unclaimed phone inputs.
	// It retains the required cutoff without selecting legacy dispatch.
	EnablePhonePasswordResetRequestModernInputRetirement bool
	// RetainPhonePasswordResetRequestModernInputRetirementHistory keeps the
	// irreversible native histories selected without exposing the modern worker.
	RetainPhonePasswordResetRequestModernInputRetirementHistory bool
	// EnableSignupOutputErasure selects trusted Go disposal of the original
	// keyed password-signup output. It does not expose a route or start jobs.
	EnableSignupOutputErasure bool
	// RetainSignupOutputErasureHistory keeps the transactional signup cleanup
	// history selected without enabling dispatch or selecting change discovery.
	RetainSignupOutputErasureHistory bool
	// EnableSignupInputErasure selects trusted Go disposal of the original
	// keyed signup input while preserving original-browser recovery. It starts
	// no job and exposes no route. Keep PasswordSignup selected for recovery.
	EnableSignupInputErasure bool
	// RetainSignupInputErasureHistory keeps the transactional disposal schema
	// and native signup recovery selected without enabling disposal.
	RetainSignupInputErasureHistory bool
	// PreparePasswordMaterialErasureHistory adds and validates erasure metadata
	// while keeping the original NOT NULL verifier constraint. It enables no
	// worker and must precede the separately planned cutover.
	PreparePasswordMaterialErasureHistory bool
	// EnablePasswordMaterialErasure selects cutover and trusted Go disposal of
	// the current password verifier. It starts no jobs and adds no HTTP routes.
	EnablePasswordMaterialErasure bool
	// RetainPasswordMaterialErasureHistory keeps the cutover history after
	// dispatch is disabled. Neither this option nor preparation enables a worker.
	RetainPasswordMaterialErasureHistory bool
	// PreparePasswordSigninRecordSweepHistory installs and validates the
	// optional schema without making signed payloads nullable or enabling work.
	PreparePasswordSigninRecordSweepHistory bool
	// EnablePasswordSigninRecordSweep selects trusted Go disposal of retained
	// signed sign-in payloads. It adds no routes or background dispatch.
	EnablePasswordSigninRecordSweep bool
	// RetainPasswordSigninRecordSweepHistory preserves the selected cutover and
	// origin index without making the worker available.
	RetainPasswordSigninRecordSweepHistory bool
	// PreparePasswordReauthenticationRecordSweepHistory installs and validates
	// native disposition history without selecting a worker or nullable payloads.
	PreparePasswordReauthenticationRecordSweepHistory bool
	// EnablePasswordReauthenticationRecordSweep explicitly selects trusted Go
	// cleanup of retained proofs. It installs no route or background dispatcher.
	EnablePasswordReauthenticationRecordSweep bool
	// RetainPasswordReauthenticationRecordSweepHistory keeps the cutover and
	// native index without exposing a worker.
	RetainPasswordReauthenticationRecordSweepHistory bool
	// PreparePasswordMFAPrimarySweepHistory adds and validates retention metadata
	// without permitting primary payload disposal or exposing a worker.
	PreparePasswordMFAPrimarySweepHistory bool
	// EnablePasswordMFAPrimarySweep selects trusted Go disposal of retained
	// non-final password MFA primaries. It starts no jobs and adds no routes.
	EnablePasswordMFAPrimarySweep bool
	// RetainPasswordMFAPrimarySweepHistory keeps the cutover and native index
	// selected after dispatch is disabled. It exposes no worker.
	RetainPasswordMFAPrimarySweepHistory bool
	// EnableMFAContinuationScopeSweep selects trusted Go disposal of retained
	// MFA continuation scopes. It adds no routes or background dispatch.
	EnableMFAContinuationScopeSweep bool
	// RetainMFAContinuationScopeSweepHistory keeps the expansion and native
	// index selected even when the scope worker is disabled.
	RetainMFAContinuationScopeSweepHistory bool
	// EnableMFAMaterialCleanup selects the trusted Go erasers for native
	// factor, verification, recovery-code and known-original output material.
	// It requires the existing mixed TOTP and OTP active-step-up graph.
	EnableMFAMaterialCleanup bool
	// RetainMFAMaterialCleanupHistory keeps forward storage selected when
	// dispatch is disabled. It exposes no cleanup worker by itself.
	RetainMFAMaterialCleanupHistory bool
	// MFACompletion selects the native identity/mfa acknowledgement, recorded
	// once the material erasers leave nothing, and its owner application. It
	// requires EnableMFAMaterialCleanup and EnableMFAContinuationScopeSweep
	// and adds no routes or dispatch.
	MFACompletion *UserAnonymizationMFACompletionConfig
	// PasswordCompletion selects the native identity/password checkpoint,
	// recorded once the Password residue gate is clear, and its owner
	// application. It implies the Password erasure sweeps and histories the
	// gate reads. Without it no cascade can settle, and readiness reports
	// password_owner_application_missing.
	PasswordCompletion *UserAnonymizationPasswordCompletionConfig
	// TOTPUnattachedEnrollmentOutputs selects exact-original reconciliation
	// and generated-output disposal for native TOTP enrollment without a
	// final attachment. It adds no routes, discovery, or automatic dispatch.
	TOTPUnattachedEnrollmentOutputs *TOTPUnattachedEnrollmentOutputCleanupConfiguration
}

// AdminUserAnonymizeSession carries the administrator's current ordinary cookie
// and its synchronizer. Neither the cookie nor CSRF token is serializable.
type AdminUserAnonymizeSession struct {
	Cookie authentication.BearerCredential
	CSRF   session.CSRFToken
}

// AdminUserAnonymizeIntent identifies one original command. The service derives
// the administrator and preconditions from current primary authority.
type AdminUserAnonymizeIntent struct {
	CommandID     identity.CommandID
	TenantID      identity.TenantID
	TargetID      identity.UserID
	Reason        identity.PolicyReason
	CorrelationID string
}

func (AdminUserAnonymizeSession) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.AdminUserAnonymizeSession(redacted)"))
}

func (AdminUserAnonymizeSession) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (AdminUserAnonymizeSession) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// UserAnonymizationService borrows a selected, initialized Reference graph. It
// is a direct-Go backend service, not an administrative route or worker.
type UserAnonymizationService struct{ state *storeState }

type userAnonymizationState struct {
	// composition is the set of lifecycle consumers this graph composes,
	// which startup records and the never-composed absence proof reads.
	composition *userAnonymizationComposition
	// eraseAbortedPreparations mirrors the implied erasure selection.
	eraseAbortedPreparations bool
	// eraseExpiredRequestInputs mirrors the implied expiry erasure selection.
	eraseExpiredRequestInputs bool
	coordinator               *kernel.Coordinator
	authorizer                authorization.Service
	http                      *userAnonymizationHTTPState
	native                    *kernel.UserAnonymizeService[passwordpg.UserAnonymizePrimaryRequest]
	payloads                  *sessionpg.AnonymizedSessionPayloadCleaner
	members                   *sessionpg.AnonymizedSessionAccountMemberCleaner
	lastLogin                 *sessionpg.AnonymizedLastLoginMethodCleaner
	updateSnapshots           *sessionpg.AnonymizedSessionUpdateSnapshotCleaner
	verifier                  *passwordpg.CookieVerificationWorkflow
	sessions                  *session.SessionService
	clock                     clock.Clock
	csrf                      session.CSRFKey
	audience                  string
	policyID                  string
	revision                  uint64
	pendingStatus             bool

	rotationSnapshots                     *sessionpg.AnonymizedSessionRotationSnapshotCleaner
	organizationSelections                *sessionpg.AnonymizedSessionOrganizationSelectionCleaner
	ssoRecoverySessions                   *sessionpg.AnonymizedSSORecoverySessionCleaner
	ssoPreAuth                            *sessionpg.AnonymizedSSOPreAuthCleaner
	sessionCompletion                     *sessionpg.AnonymizedSessionCompletion
	sessionCompletionSchema               string
	sessionApplication                    *kernel.UserAnonymizeSessionApplication
	sessionCacheCleanup                   *userAnonymizationSessionCacheState
	localePreferenceHistory               bool
	localePreferences                     *i18npg.UserAnonymizePreferenceContributor
	localeOwnerApplicationHistory         bool
	localeApplication                     *kernel.UserAnonymizeLocaleApplication
	impersonationReasons                  *impersonationpg.UserAnonymizeReasonContributor
	impersonationApplication              *kernel.UserAnonymizeImpersonationApplication
	oauthSchema                           string
	oauth                                 *oauthpg.UserAnonymization
	oauthApplication                      *kernel.UserAnonymizeOAuthApplication
	webauthn                              *webauthnpg.UserAnonymizeContributor
	webauthnApplication                   *kernel.UserAnonymizeWebAuthnApplication
	passkey                               *passkeypg.UserAnonymizeContributor
	passkeyApplication                    *kernel.UserAnonymizePasskeyApplication
	passkeySignup                         bool
	oneTapSchema                          string
	oneTap                                *oauthpg.OneTapUserAnonymization
	oneTapApplication                     *kernel.UserAnonymizeOneTapApplication
	oauthProxy                            *userAnonymizationOAuthProxyState
	sso                                   *ssopg.SSOAnonymization
	ssoApplication                        *kernel.UserAnonymizeSSOApplication
	ssoErasesTokens                       bool
	apiKey                                *apikeypg.UserAnonymization
	apiKeyApplication                     *kernel.UserAnonymizeAPIKeyApplication
	apiKeyCacheApplication                *kernel.UserAnonymizeAPIKeyApplication
	authorization                         *kernel.UserAnonymizeAuthorization
	authorizationApplication              *kernel.UserAnonymizeAuthorizationApplication
	authorizationCacheApplication         *kernel.UserAnonymizeAuthorizationApplication
	audit                                 *auditpg.UserAnonymizeAuditContributor
	auditApplication                      *kernel.UserAnonymizeAuditApplication
	oauthServer                           *userAnonymizationOAuthServerState
	risk                                  *userAnonymizationRiskState
	capability                            *userAnonymizationCapabilityState
	emailApplication                      bool
	settlementComposed                    bool
	settlement                            *kernel.UserAnonymizeSettlementService
	phoneApplication                      bool
	queuedDeliveryHistory                 bool
	queuedDelivery                        *deliverypg.UserAnonymizePayloadCleaner
	signupDeliveryEnabled                 bool
	resetDeliveryEnabled                  bool
	magicLinkDeliveryEnabled              bool
	expiredDeliveryHistory                bool
	expiredDeliveryEnabled                bool
	passwordChangeOutputHistory           bool
	passwordChangeOutputDurableHistory    bool
	passwordChangeOutputDurable           bool
	passwordChangeOutputs                 *passwordpg.Repository
	passwordChangeInputHistory            bool
	passwordChangeInputs                  *passwordpg.Repository
	passwordChangeUnclaimedHistory        bool
	passwordChangeUnclaimed               *passwordpg.KeyedPasswordChangeService
	passwordChangeAbortedCustodyHistory   bool
	passwordChangeAbortedCustody          *passwordpg.KeyedPasswordChangeService
	passwordChangeAbortedDiscovery        bool
	passwordChangeUnclaimedDiscovery      bool
	passwordChangeInputObservationHistory bool
	passwordResetOutputHistory            bool
	passwordResetOutputDurableHistory     bool
	passwordResetOutputDurable            bool
	passwordResetOutputs                  *passwordpg.Repository
	resetRequestOutputHistory             bool
	resetRequestOutputDurableHistory      bool
	resetRequestOutputDurable             bool
	resetRequestOutputs                   *passwordpg.Repository
	phoneResetOutputHistory               bool
	phoneResetOutputDurableHistory        bool
	phoneResetOutputDurable               bool
	phoneResetOutputs                     *passwordpg.Repository
	phoneResetRequestOutputHistory        bool
	phoneResetRequestOutputs              *passwordpg.Repository
	phoneResetRequestOutputDurableHistory bool
	phoneResetRequestOutputDurable        bool
	phoneResetRequestInputHistory         bool
	phoneResetRequestInputs               *passwordpg.Repository
	phoneResetHistoricalInputHistory      bool
	phoneResetHistoricalInputs            *passwordpg.PhonePasswordResetRequestService
	phoneResetHistoricalDiscoveryHistory  bool
	phoneResetHistoricalDiscovery         bool
	phoneResetModernInputHistory          bool
	phoneResetModernInputs                *passwordpg.PhonePasswordResetRequestService
	passwordSelection                     passwordpg.UserAnonymizeMaterialSelection
	signupOutputHistory                   bool
	signupOutputEnabled                   bool
	signupInputHistory                    bool
	signupInputEnabled                    bool
	passwordMaterialHistory               passwordMaterialHistoryMode
	passwordMaterial                      *passwordpg.Repository
	passwordSigninRecordHistory           passwordSigninRecordHistoryMode
	passwordSigninRecords                 *passwordpg.Repository
	passwordReauthenticationRecordHistory passwordReauthenticationRecordHistoryMode
	passwordReauthenticationRecords       *passwordpg.Repository
	passwordMFAPrimaryHistory             passwordMFAPrimaryHistoryMode
	passwordMFAPrimaries                  *passwordMFAPrimarySweepState
	mfaContinuationScopeHistory           bool
	mfaContinuationScopeSelection         *kernel.UserAnonymizeConsumerSelection
	mfaMaterialCleanupHistory             bool
	mfaMaterialCleanup                    *mfaMaterialCleanupState
	mfaCompletion                         *mfaCompletionState
	deliveryCompletion                    *deliveryCompletionState
	passwordCompletion                    *passwordCompletionState
	mfaReplacementOutputCleanup           *MFAReplacementOutputCleanupConfiguration
	totpProvisioningOutputCleanup         *TOTPProvisioningOutputCleanupConfiguration
	totpProvisioningOutputSelection       kernel.UserAnonymizeConsumerSelection
	totpStepUpOutputCleanup               *TOTPStepUpOutputCleanupConfiguration
	totpStepUpOutputSelection             kernel.UserAnonymizeConsumerSelection
	totpAbortedEnrollmentOutputCleanup    *TOTPAbortedEnrollmentOutputCleanupConfiguration
	totpAbortedEnrollmentOutputSelection  kernel.UserAnonymizeTOTPEnrollmentOutputSelection
	totpAbortedEnrollmentOutputOwner      *mfapg.TOTPEnrollmentService
	totpUnattachedOutputCleanup           *TOTPUnattachedEnrollmentOutputCleanupConfiguration
	totpUnattachedOutputSelection         kernel.UserAnonymizeConsumerSelection
	trustedDeviceOutputCleanup            *TrustedDeviceOutputCleanupConfiguration
	trustedDeviceOutputSelection          kernel.UserAnonymizeConsumerSelection
	trustedDeviceOutputRevocationHistory  bool
	mfaOTPInputCleanup                    *mfaOTPInputCleanupState
}

func (c *UserAnonymizationConfiguration) phoneResetOutputHistorySelected() bool {
	return c != nil && (c.EnablePhonePasswordResetCompletionOutputSweep || c.RetainPhonePasswordResetCompletionOutputSweepHistory ||
		c.EnablePhoneResetCompletionOutputDurableProgress || c.RetainPhoneResetCompletionOutputDurableProgressHistory)
}

func (c *UserAnonymizationConfiguration) resetRequestOutputHistorySelected() bool {
	return c != nil && (c.EnablePasswordResetRequestOutputSweep || c.RetainPasswordResetRequestOutputSweepHistory ||
		c.EnablePasswordResetRequestOutputDurableProgress || c.RetainPasswordResetRequestOutputDurableProgressHistory)
}

func validateUserAnonymizationSelection(c StoreConfiguration) error {
	if h := c.HTTPUserAnonymization; h != nil && (c.UserAnonymization == nil || c.HTTPRate == nil || c.HTTPPreAuth == nil || c.HTTPPreAuth.Device == nil || len(h.TrustedOrigins) < 1 || len(h.TrustedOrigins) > 128) {
		return identity.InvalidInputError{Field: "reference_http_user_anonymization"}
	}
	if c.UserAnonymization == nil {
		return nil
	}
	// A composed SocialOAuth stores provider custody, so anonymization must
	// erase it: the OAuth worker is required, never silently absent.
	if (c.SocialOAuth != nil) != (c.UserAnonymization.OAuth != nil) || c.SocialOAuth != nil &&
		!c.SocialOAuth.RetainUnlinkRevocationHistory && (c.SocialOAuth.Unlink == nil || c.SocialOAuth.Unlink.ProviderRevocation == nil) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_oauth"}
	}
	// A composed WebAuthn store holds the user's credentials, ceremonies and
	// effects, so the webauthn worker is required, never silently absent.
	if (c.Passkey != nil || c.SecurityKeys != nil) != (c.UserAnonymization.WebAuthn != nil) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_webauthn"}
	}
	// A composed passkey store holds the user's mappings and contexts, so the
	// passkey worker is required, and refused without the store.
	if (c.Passkey != nil) != (c.UserAnonymization.Passkey != nil) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_passkey"}
	}
	// The delivery completion acknowledges erasure of delivery payloads, so
	// it is refused without delivery; its compose then requires an eraser for
	// every attributable payload kind. Until it is selected, a cascade over
	// composed delivery stays pending.
	if c.UserAnonymization.DeliveryCompletion != nil && c.Delivery == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_delivery_completion"}
	}
	if err := validateUserAnonymizationOneTap(c); err != nil {
		return err
	}
	// A composed proxy preview is a lifecycle consumer: its worker is always
	// composed, never silently absent.
	if (c.OAuthProxyPreview != nil) != (c.UserAnonymization.OAuthProxy != nil) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_oauth_proxy"}
	}
	// A composed enterprise SSO feature owns the sso consumer, so its worker
	// and owner application are required, never silently absent.
	if c.enterpriseSSOComposed() != (c.UserAnonymization.SSO != nil) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_sso"}
	}
	// Composed API keys hold user data, so anonymization must erase them,
	// whichever graph composes the key storage.
	if (c.APIKey != nil || c.HTTPAPIKeyDeleteExpired != nil) != (c.UserAnonymization.APIKey != nil) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_apikey"}
	}
	if c.UserAnonymization.TOTPUnattachedEnrollmentOutputs != nil && c.MFAEnrollment == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_totp_unattached_enrollment_output"}
	}
	if c.UserAnonymization.EnableMFAMaterialCleanup &&
		(c.MFAEnrollment == nil || c.MFAEnrollment.ActiveStepUp == nil ||
			c.MFAOTPEnrollment == nil || c.MFAOTPEnrollment.ActiveStepUp == nil) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_mfa_material"}
	}
	if c.UserAnonymization.RetainMFAMaterialCleanupHistory &&
		(c.MFAEnrollment == nil || c.MFAEnrollment.ActiveStepUp == nil ||
			c.MFAOTPEnrollment == nil || c.MFAOTPEnrollment.ActiveStepUp == nil) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_mfa_material_history"}
	}
	if c.UserAnonymization.EnablePasswordResetCompletionOutputDurableProgress && !c.UserAnonymization.EnablePasswordResetCompletionOutputSweep {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_reset_completion_output_progress"}
	}
	if c.UserAnonymization.EnablePhoneResetCompletionOutputDurableProgress && !c.UserAnonymization.EnablePhonePasswordResetCompletionOutputSweep {
		return identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_completion_output_progress"}
	}
	if c.UserAnonymization.EnablePasswordResetRequestOutputDurableProgress && !c.UserAnonymization.EnablePasswordResetRequestOutputSweep {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_reset_request_output_progress"}
	}
	if c.UserAnonymization.EnableSignupOutputErasure && c.PasswordSignup == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_signup_output"}
	}
	if (c.UserAnonymization.EnableSignupInputErasure || c.UserAnonymization.RetainSignupInputErasureHistory) && c.PasswordSignup == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_signup_input"}
	}
	if c.UserAnonymization.resetRequestOutputHistorySelected() && c.PasswordReset == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_reset_request_output"}
	}
	if err := validatePhoneResetRequestOutputSelection(c); err != nil {
		return err
	}
	if c.UserAnonymization.phoneResetRequestInputHistorySelected() && c.PhonePasswordReset == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_request_input"}
	}
	if err := validatePhoneResetHistoricalInputSelection(c); err != nil {
		return err
	}
	if c.UserAnonymization.PreparePasswordMaterialErasureHistory && (c.UserAnonymization.passwordMaterialErasureSelected() || c.UserAnonymization.RetainPasswordMaterialErasureHistory) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_material_history"}
	}
	if c.UserAnonymization.EnablePasswordChangeUnclaimedInputRetirement && c.PasswordChange == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_change_unclaimed_input"}
	}
	if c.UserAnonymization.EnablePasswordChangeAbortedCustodyErasure && c.PasswordChange == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_change_aborted_custody"}
	}
	if c.UserAnonymization.EnablePasswordChangeAbortedCustodyDiscovery && !c.UserAnonymization.EnablePasswordChangeAbortedCustodyErasure {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_change_aborted_custody_discovery"}
	}
	if c.UserAnonymization.EnablePasswordChangeUnclaimedInputDiscovery && !c.UserAnonymization.EnablePasswordChangeUnclaimedInputRetirement {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_change_unclaimed_input_discovery"}
	}
	if c.UserAnonymization.PreparePasswordSigninRecordSweepHistory && (c.UserAnonymization.passwordSigninRecordSweepSelected() || c.UserAnonymization.RetainPasswordSigninRecordSweepHistory) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_signin_record_history"}
	}
	if c.UserAnonymization.PreparePasswordReauthenticationRecordSweepHistory && (c.UserAnonymization.passwordReauthenticationRecordSweepSelected() || c.UserAnonymization.RetainPasswordReauthenticationRecordSweepHistory) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_reauthentication_record_history"}
	}
	if c.UserAnonymization.PreparePasswordMFAPrimarySweepHistory && (c.UserAnonymization.passwordMFAPrimarySweepSelected() || c.UserAnonymization.RetainPasswordMFAPrimarySweepHistory) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_mfa_primary_history"}
	}
	if c.UserAnonymization.PolicyID == "" || c.PasswordVerification == nil || c.Session == nil || c.PasswordSignin == nil || c.PasswordSignin.TOTP == nil || c.PasswordSignin.Native.Transport != password.CookieSignin ||
		c.OTP == nil || c.OTP.Store.UserPolicyNamespace != "identity-self" || c.MFAEnrollment == nil || c.Passkey == nil || c.Passkey.Standalone != nil ||
		c.OAuthWorkload != nil || c.ProviderDiscovery != nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization"}
	}
	if c.UserAnonymization.phoneResetOutputHistorySelected() {
		schema := c.PasswordSignin.Native.Session.Schema
		if schema == "" || schema != c.Session.Native.Execution.Repository.Schema || c.PasswordReset != nil && schema != c.PasswordReset.Native.Session.Schema {
			return identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_output"}
		}
	}
	if c.UserAnonymization.EnableSessionPayloadSweep && (!c.Session.RotationHistory || c.Session.Native.Execution.Repository.Schema != c.PasswordSignin.Native.Session.Schema) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_session_payloads"}
	}
	if c.UserAnonymization.EnableAccountMemberSweep && (!c.Session.AccountSetAnonymizationHistory || c.Session.Native.Execution.Repository.Schema != c.PasswordSignin.Native.Session.Schema) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_account_members"}
	}
	if c.UserAnonymization.EnableLastLoginMethodSweep && (!c.Session.LastLoginMethodHistory || c.Session.Native.Execution.Repository.Schema != c.PasswordSignin.Native.Session.Schema) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_last_login_methods"}
	}
	if c.UserAnonymization.EnableUpdateSnapshotSweep && (!c.Session.UpdateSnapshotAnonymizationHistory || !c.Session.DeviceHistory || c.Session.Native.Execution.Repository.Schema != c.PasswordSignin.Native.Session.Schema) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_update_snapshots"}
	}
	if c.UserAnonymization.EnableRotationSnapshotSweep && (!c.Session.RotationSnapshotAnonymizationHistory || !c.Session.RotationHistory || c.Session.Native.Execution.Repository.Schema != c.PasswordSignin.Native.Session.Schema) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_rotation_snapshots"}
	}
	if c.UserAnonymization.EnableOrganizationSelectionSweep && (!c.Session.OrganizationSelectionAnonymizationHistory || !c.Session.OrganizationSelectionHistory || c.Session.Native.Execution.Repository.Schema != c.PasswordSignin.Native.Session.Schema) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_organization_selections"}
	}
	if c.UserAnonymization.EnableSSORecoverySessionSweep && (!c.Session.SSORecoverySessionAnonymizationHistory || !c.Session.SSORecoverySessionHistory || c.Session.Native.Execution.Repository.Schema != c.PasswordSignin.Native.Session.Schema) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_sso_recovery_sessions"}
	}
	if c.UserAnonymization.EnableSSOPreAuthSweep && (!c.Session.SSORecoveryPreAuthAnonymizationHistory || !c.Session.SSORecoverySessionHistory || c.Session.Native.Execution.Repository.Schema != c.PasswordSignin.Native.Session.Schema) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_sso_preauth"}
	}
	if c.UserAnonymization.EnableSessionCacheInvalidation && (c.Session.Cache == nil || c.Session.Native.Execution.Repository.Schema != c.PasswordSignin.Native.Session.Schema) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_session_cache"}
	}
	if c.UserAnonymization.SessionCacheAcknowledgement != nil && !c.UserAnonymization.EnableSessionCacheInvalidation {
		return identity.InvalidInputError{Field: "reference_user_anonymization_session_cache_acknowledgement"}
	}
	if c.UserAnonymization.EnableSessionCacheOwnerApplication && c.UserAnonymization.SessionCacheAcknowledgement == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_session_cache_application"}
	}
	if (c.UserAnonymization.LocalePreferences != nil || c.UserAnonymization.RetainLocalePreferenceHistory) &&
		c.LocalePreferences == nil && !c.RetainLocalePreferenceHistory {
		return identity.InvalidInputError{Field: "reference_user_anonymization_locale_preferences"}
	}
	// Settlement needs every frozen consumer, so a composition with an
	// impersonation store must select its reason erasure worker.
	if (c.UserAnonymization.ImpersonationReasons != nil) != (c.Impersonation != nil) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_impersonation_reasons"}
	}
	if (c.UserAnonymization.QueuedDelivery != nil || c.UserAnonymization.RetainQueuedDeliveryHistory || c.UserAnonymization.RetainExpiredDeliveryHistory) &&
		(c.Delivery == nil || !c.Delivery.Enqueue.StateTracking) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_queued_delivery"}
	}
	return validateUserAnonymizationSessionCompletion(c.UserAnonymization)
}

func composeUserAnonymization(c StoreConfiguration, d ReferenceDependencies, verification *passwordVerificationState, phoneReset *phonePasswordResetState, crypto *envelope.Service) (*userAnonymizationState, error) {
	n := c.UserAnonymization
	if n == nil {
		return nil, nil
	}
	if verification == nil || verification.native == nil || verification.cookie == nil {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization"}
	}
	primary, err := passwordpg.NewUserAnonymizePrimarySource(verification.native, passwordpg.UserAnonymizePrimaryConfig{
		Audience: n.Audience, MaximumAge: n.ProofMaximumAge, CSRFKeys: c.PasswordVerification.CSRFKeys,
	})
	if err != nil {
		return nil, err
	}
	config := c.PasswordVerification.Native.Coordinator
	repo, err := kernel.NewRepository(d.PostgreSQL, kernel.Config{MaximumDuration: config.MaximumDuration})
	if err != nil {
		return nil, err
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, audit, outbox})
	if err != nil {
		return nil, err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(d.PostgreSQL, registry, config, c.OTP.RequestKeys)
	if err != nil {
		return nil, err
	}
	native, err := kernel.NewUserAnonymizeService(coordinator, repo, kernel.UserAnonymizeServiceConfig[passwordpg.UserAnonymizePrimaryRequest]{
		RetentionPolicyVersion: n.RetentionPolicyVersion, MaximumCascadeDuration: n.MaximumCascadeDuration, ConsumerContracts: n.ConsumerContracts,
		PreparePassword: func(ctx context.Context, command identity.Command, req passwordpg.UserAnonymizePrimaryRequest) (kernel.UserAnonymizePasswordAdmission, error) {
			return primary.Prepare(ctx, command, req)
		},
		AdvanceFactor: mfapg.AdvanceUserAnonymizeFactor, AdvancePasskey: passkeypg.AdvanceUserAnonymizePasskey,
	})
	if err != nil {
		return nil, err
	}
	ordinary := c.Session.Native
	validation := ordinary.Validation
	validation.Clock = ordinary.Execution.Clock
	login := c.PasswordSignin.Native
	sessions, err := sessionpg.NewMFAPasswordSessionService(d.PostgreSQL, sessionpg.SessionServiceConfig{
		Repository: ordinary.Execution.Repository, Profile: login.Profile, Validation: validation,
	})
	if err != nil {
		return nil, err
	}
	var payloads *sessionpg.AnonymizedSessionPayloadCleaner
	if n.EnableSessionPayloadSweep {
		payloads, err = sessionpg.NewAnonymizedSessionPayloadCleaner(d.PostgreSQL, ordinary.Execution.Repository, n.ConsumerContracts["identity/session"], n.RetentionPolicyVersion)
		if err != nil {
			return nil, err
		}
	}
	var members *sessionpg.AnonymizedSessionAccountMemberCleaner
	if n.EnableAccountMemberSweep {
		members, err = sessionpg.NewAnonymizedSessionAccountMemberCleaner(d.PostgreSQL, ordinary.Execution.Repository, n.ConsumerContracts["identity/session"], n.RetentionPolicyVersion)
		if err != nil {
			return nil, err
		}
	}
	var lastLogin *sessionpg.AnonymizedLastLoginMethodCleaner
	if n.EnableLastLoginMethodSweep {
		lastLogin, err = sessionpg.NewAnonymizedLastLoginMethodCleaner(d.PostgreSQL, ordinary.Execution.Repository, n.ConsumerContracts["identity/session"], n.RetentionPolicyVersion)
		if err != nil {
			return nil, err
		}
	}
	var updateSnapshots *sessionpg.AnonymizedSessionUpdateSnapshotCleaner
	if n.EnableUpdateSnapshotSweep {
		updateSnapshots, err = sessionpg.NewAnonymizedSessionUpdateSnapshotCleaner(d.PostgreSQL, ordinary.Execution.Repository, n.ConsumerContracts["identity/session"], n.RetentionPolicyVersion)
		if err != nil {
			return nil, err
		}
	}
	var rotationSnapshots *sessionpg.AnonymizedSessionRotationSnapshotCleaner
	if n.EnableRotationSnapshotSweep {
		rotationSnapshots, err = sessionpg.NewAnonymizedSessionRotationSnapshotCleaner(d.PostgreSQL, ordinary.Execution.Repository, n.ConsumerContracts["identity/session"], n.RetentionPolicyVersion)
		if err != nil {
			return nil, err
		}
	}
	var organizationSelections *sessionpg.AnonymizedSessionOrganizationSelectionCleaner
	if n.EnableOrganizationSelectionSweep {
		organizationSelections, err = sessionpg.NewAnonymizedSessionOrganizationSelectionCleaner(d.PostgreSQL, ordinary.Execution.Repository, n.ConsumerContracts["identity/session"], n.RetentionPolicyVersion)
		if err != nil {
			return nil, err
		}
	}
	var ssoRecoverySessions *sessionpg.AnonymizedSSORecoverySessionCleaner
	if n.EnableSSORecoverySessionSweep {
		ssoRecoverySessions, err = sessionpg.NewAnonymizedSSORecoverySessionCleaner(d.PostgreSQL, ordinary.Execution.Repository, n.ConsumerContracts["identity/session"], n.RetentionPolicyVersion)
		if err != nil {
			return nil, err
		}
	}
	var ssoPreAuth *sessionpg.AnonymizedSSOPreAuthCleaner
	if n.EnableSSOPreAuthSweep {
		ssoPreAuth, err = sessionpg.NewAnonymizedSSOPreAuthCleaner(d.PostgreSQL, ordinary.Execution.Repository, n.ConsumerContracts["identity/session"], n.RetentionPolicyVersion)
		if err != nil {
			return nil, err
		}
	}
	var completion *sessionpg.AnonymizedSessionCompletion
	var completionSchema string
	var application *kernel.UserAnonymizeSessionApplication
	if n.SessionCompletion != nil {
		completion, err = sessionpg.NewAnonymizedSessionCompletion(d.PostgreSQL, sessionpg.SessionAnonymizationCompletionConfiguration{
			Repository: ordinary.Execution.Repository, ConsumerContract: n.ConsumerContracts["identity/session"], RetentionPolicyVersion: n.RetentionPolicyVersion,
			CurrentKeyVersion: n.SessionCompletion.CurrentKeyVersion, RetainedKeys: n.SessionCompletion.RetainedKeys,
		})
		if err != nil {
			return nil, err
		}
		completionSchema = ordinary.Execution.Repository.Schema
		if n.SessionCompletion.EnableOwnerApplication {
			application, err = kernel.NewUserAnonymizeSessionApplication(d.PostgreSQL, kernel.UserAnonymizeSessionApplicationConfig{
				ConsumerContract: n.ConsumerContracts["identity/session"], RetentionPolicyVersion: n.RetentionPolicyVersion,
				MaximumDuration: config.MaximumDuration, Completion: completion,
			})
			if err != nil {
				return nil, err
			}
		}
	}
	var cacheCleanup *userAnonymizationSessionCacheState
	if n.EnableSessionCacheInvalidation {
		cacheCleanup, err = newUserAnonymizationSessionCacheState(d.PostgreSQL, ordinary.Execution.Repository, n.ConsumerContracts["identity/session/valkey"], n.RetentionPolicyVersion, n.SessionCacheAcknowledgement)
		if err != nil {
			return nil, err
		}
		cacheCleanup.applyToOwner = n.EnableSessionCacheOwnerApplication
	}
	var localePreferences *i18npg.UserAnonymizePreferenceContributor
	var localeApplication *kernel.UserAnonymizeLocaleApplication
	if keys := n.LocalePreferences; keys != nil {
		localePreferences, err = i18npg.NewUserAnonymizePreferenceContributor(d.PostgreSQL, i18npg.UserAnonymizePreferenceConfig{
			MaximumDuration: min(config.MaximumDuration, 5*time.Second), ConsumerContract: n.ConsumerContracts["identity/i18n"],
			RetentionPolicyVersion: n.RetentionPolicyVersion, CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys,
		})
		if err != nil {
			return nil, err
		}
		if keys.EnableOwnerApplication {
			localeApplication, err = kernel.NewUserAnonymizeLocaleApplication(d.PostgreSQL, kernel.UserAnonymizeLocaleApplicationConfig{
				ConsumerContract: n.ConsumerContracts["identity/i18n"], RetentionPolicyVersion: n.RetentionPolicyVersion,
				MaximumDuration: config.MaximumDuration, Completion: localePreferences,
			})
			if err != nil {
				return nil, err
			}
		}
	}
	var impersonationReasons *impersonationpg.UserAnonymizeReasonContributor
	var impersonationApplication *kernel.UserAnonymizeImpersonationApplication
	if keys := n.ImpersonationReasons; keys != nil {
		impersonationReasons, err = impersonationpg.NewUserAnonymizeReasonContributor(d.PostgreSQL, impersonationpg.UserAnonymizeReasonConfig{
			MaximumDuration: min(config.MaximumDuration, 5*time.Second), ConsumerContract: n.ConsumerContracts["identity/impersonation"],
			RetentionPolicyVersion: n.RetentionPolicyVersion, CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys,
		})
		if err != nil {
			return nil, err
		}
		if keys.EnableOwnerApplication {
			impersonationApplication, err = kernel.NewUserAnonymizeImpersonationApplication(d.PostgreSQL, kernel.UserAnonymizeImpersonationApplicationConfig{
				ConsumerContract: n.ConsumerContracts["identity/impersonation"], RetentionPolicyVersion: n.RetentionPolicyVersion,
				MaximumDuration: config.MaximumDuration, Completion: impersonationReasons,
			})
			if err != nil {
				return nil, err
			}
		}
	}
	oauthSchema, oauth, oauthApplication, err := composeUserAnonymizationOAuth(c, d, config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	webauthn, webauthnApplication, err := composeUserAnonymizationWebAuthn(c, d, config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	passkey, passkeyApplication, err := composeUserAnonymizationPasskey(c, d, config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	oneTapSchema, oneTap, oneTapApplication, err := composeUserAnonymizationOneTap(c, d, config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	oauthProxy, err := composeUserAnonymizationOAuthProxy(c, d, config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	sso, ssoApplication, err := composeUserAnonymizationSSO(c, d, config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	queuedDelivery, err := composeUserAnonymizationQueuedDelivery(c, d.PostgreSQL, crypto, config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	deliveryCompletion, err := composeUserAnonymizationDeliveryCompletion(c, d.PostgreSQL, crypto, config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	expiredDelivery := n.QueuedDelivery != nil && n.QueuedDelivery.EnableExpiredUncertain
	signupDelivery := n.QueuedDelivery != nil && n.QueuedDelivery.EnableSignup
	resetDelivery := n.QueuedDelivery != nil && n.QueuedDelivery.EnableEmailReset
	magicLinkDelivery := n.QueuedDelivery != nil && n.QueuedDelivery.EnableMagicLink
	expiredDeliveryHistory := n.RetainExpiredDeliveryHistory || expiredDelivery
	if n.EnablePasswordChangeOutputDurableProgress && !n.EnablePasswordChangeOutputSweep {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_password_change_output_progress"}
	}
	durableOutputHistory := n.EnablePasswordChangeOutputDurableProgress || n.RetainPasswordChangeOutputDurableProgressHistory
	abortedCustodyHistory := n.EnablePasswordChangeAbortedCustodyErasure || n.RetainPasswordChangeAbortedCustodyErasureHistory
	durableResetOutputHistory := n.EnablePasswordResetCompletionOutputDurableProgress || n.RetainPasswordResetCompletionOutputDurableProgressHistory
	durablePhoneResetOutputHistory := n.EnablePhoneResetCompletionOutputDurableProgress || n.RetainPhoneResetCompletionOutputDurableProgressHistory
	durableResetRequestOutputHistory := n.EnablePasswordResetRequestOutputDurableProgress || n.RetainPasswordResetRequestOutputDurableProgressHistory
	var passwordChangeOutputs *passwordpg.Repository
	if n.EnablePasswordChangeOutputSweep {
		passwordChangeOutputs = verification.proofs
		if passwordChangeOutputs == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_password_change_output"}
		}
	}
	var passwordChangeInputs *passwordpg.Repository
	if n.EnablePasswordChangeInputSweep {
		passwordChangeInputs = verification.proofs
		if passwordChangeInputs == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_password_change_input"}
		}
	}
	var passwordResetOutputs *passwordpg.Repository
	if n.EnablePasswordResetCompletionOutputSweep {
		passwordResetOutputs = verification.proofs
		if passwordResetOutputs == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_password_reset_output"}
		}
	}
	var phoneResetOutputs *passwordpg.Repository
	if n.EnablePhonePasswordResetCompletionOutputSweep {
		phoneResetOutputs = verification.proofs
		if phoneResetOutputs == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_output"}
		}
	}
	var resetRequestOutputs *passwordpg.Repository
	if n.EnablePasswordResetRequestOutputSweep {
		resetRequestOutputs = verification.proofs
		if resetRequestOutputs == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_password_reset_request_output"}
		}
	}
	var phoneResetRequestOutputs *passwordpg.Repository
	if n.EnablePhonePasswordResetRequestOutputSweep {
		phoneResetRequestOutputs = verification.proofs
		if phoneResetRequestOutputs == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_request_output"}
		}
	}
	var phoneResetRequestInputs *passwordpg.Repository
	if n.EnablePhonePasswordResetRequestInputSweep {
		phoneResetRequestInputs = verification.proofs
		if phoneResetRequestInputs == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_request_input"}
		}
	}
	var phoneResetHistoricalInputs *passwordpg.PhonePasswordResetRequestService
	if n.EnablePhonePasswordResetRequestHistoricalInputRetirement {
		if phoneReset == nil || phoneReset.request == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_request_historical_input"}
		}
		phoneResetHistoricalInputs = phoneReset.request
	}
	var phoneResetModernInputs *passwordpg.PhonePasswordResetRequestService
	if n.EnablePhonePasswordResetRequestModernInputRetirement {
		if phoneReset == nil || phoneReset.request == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_request_modern_input"}
		}
		phoneResetModernInputs = phoneReset.request
	}
	var material *passwordpg.Repository
	if n.passwordMaterialErasureSelected() {
		material = verification.proofs
		if material == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_password_material"}
		}
	}
	var signinRecords *passwordpg.Repository
	if n.passwordSigninRecordSweepSelected() {
		signinRecords = verification.proofs
		if signinRecords == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_password_signin_record"}
		}
	}
	var mfaPrimaries *passwordMFAPrimarySweepState
	var reauthenticationRecords *passwordpg.Repository
	if n.passwordReauthenticationRecordSweepSelected() {
		reauthenticationRecords = verification.proofs
		if reauthenticationRecords == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_password_reauthentication_record"}
		}
	}
	if n.passwordMFAPrimarySweepSelected() {
		if verification.proofs == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_password_mfa_primary"}
		}
		mfaPrimaries = &passwordMFAPrimarySweepState{origins: verification.proofs}
	}
	var continuationScopes *kernel.UserAnonymizeConsumerSelection
	if n.EnableMFAContinuationScopeSweep {
		continuationScopes = &kernel.UserAnonymizeConsumerSelection{
			ID: "identity/mfa", Contract: n.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		}
	}
	var mfaMaterial *mfaMaterialCleanupState
	if n.EnableMFAMaterialCleanup {
		mfaMaterial = &mfaMaterialCleanupState{selection: kernel.UserAnonymizeConsumerSelection{
			ID: "identity/mfa", Contract: n.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		}}
	}
	mfaCompletion, err := composeUserAnonymizationMFACompletion(d, n, config.MaximumDuration, c.MFAOTPEnrollment != nil)
	if err != nil {
		return nil, err
	}
	authorizationOwner, authorizationApplication, authorizationCacheApplication, err := composeUserAnonymizationAuthorization(d, n, config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	auditOwner, auditApplication, err := composeUserAnonymizationAudit(d, n, config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	passwordCompletion, err := composeUserAnonymizationPasswordCompletion(c, d, n, config.MaximumDuration, phoneResetHistoricalInputs)
	if err != nil {
		return nil, err
	}
	var unattachedTOTP *TOTPUnattachedEnrollmentOutputCleanupConfiguration
	var unattachedSelection kernel.UserAnonymizeConsumerSelection
	selectedUnattached := n.TOTPUnattachedEnrollmentOutputs
	if mfaCompletion != nil && c.MFAEnrollment != nil {
		// Completion records nothing while unattached TOTP output remains.
		if selectedUnattached == nil {
			selectedUnattached = &TOTPUnattachedEnrollmentOutputCleanupConfiguration{Enable: true}
		} else if !selectedUnattached.Enable {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_mfa_completion"}
		}
	}
	if selected := selectedUnattached; selected != nil {
		choice := *selected
		unattachedTOTP = &choice
		unattachedSelection = kernel.UserAnonymizeConsumerSelection{
			ID: "identity/mfa", Contract: n.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		}
	}
	if n.SettlementSubject == "" {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_settlement"}
	}
	state := &userAnonymizationState{eraseAbortedPreparations: c.eraseAbortedPasswordPreparations(), eraseExpiredRequestInputs: c.eraseExpiredRequestInputs(), coordinator: coordinator, authorizer: config.AdmissionPolicy.Authorization, native: native, verifier: verification.cookie, sessions: sessions, clock: validation.Clock,
		csrf: login.CSRFKey, audience: n.Audience, policyID: n.PolicyID, revision: config.AdmissionPolicy.PolicyVersion, pendingStatus: n.EnablePendingStatus, payloads: payloads, members: members, lastLogin: lastLogin,
		updateSnapshots: updateSnapshots, rotationSnapshots: rotationSnapshots, organizationSelections: organizationSelections, ssoRecoverySessions: ssoRecoverySessions, ssoPreAuth: ssoPreAuth,
		sessionCompletion: completion, sessionCompletionSchema: completionSchema, sessionApplication: application, sessionCacheCleanup: cacheCleanup,
		localePreferenceHistory: n.RetainLocalePreferenceHistory || localePreferences != nil, localePreferences: localePreferences,
		localeOwnerApplicationHistory: n.RetainLocaleOwnerApplicationHistory || localeApplication != nil, localeApplication: localeApplication,
		impersonationReasons: impersonationReasons, impersonationApplication: impersonationApplication,
		oauthSchema: oauthSchema, oauth: oauth, oauthApplication: oauthApplication, oauthProxy: oauthProxy,
		webauthn: webauthn, webauthnApplication: webauthnApplication,
		passkey: passkey, passkeyApplication: passkeyApplication, passkeySignup: passkey != nil && c.Passkey.Signup != nil,
		oneTapSchema: oneTapSchema, oneTap: oneTap, oneTapApplication: oneTapApplication,
		sso: sso, ssoApplication: ssoApplication, ssoErasesTokens: sso != nil && c.enterpriseSSOSignInComposed(),
		emailApplication:      n.EnableEmailOwnerApplication,
		settlementComposed:    true,
		phoneApplication:      n.EnablePhoneOwnerApplication,
		queuedDeliveryHistory: n.RetainQueuedDeliveryHistory || queuedDelivery != nil || expiredDeliveryHistory, queuedDelivery: queuedDelivery,
		expiredDeliveryHistory: expiredDeliveryHistory, expiredDeliveryEnabled: expiredDelivery, signupDeliveryEnabled: signupDelivery,
		resetDeliveryEnabled: resetDelivery, magicLinkDeliveryEnabled: magicLinkDelivery,
		passwordChangeOutputHistory:        n.EnablePasswordChangeOutputSweep || n.RetainPasswordChangeOutputSweepHistory || durableOutputHistory,
		passwordChangeOutputDurableHistory: durableOutputHistory, passwordChangeOutputDurable: n.EnablePasswordChangeOutputDurableProgress,
		passwordChangeInputHistory:            n.EnablePasswordChangeInputSweep || n.RetainPasswordChangeInputSweepHistory,
		passwordChangeInputs:                  passwordChangeInputs,
		passwordChangeUnclaimedHistory:        n.EnablePasswordChangeUnclaimedInputRetirement || n.RetainPasswordChangeUnclaimedInputRetirementHistory || abortedCustodyHistory,
		passwordChangeAbortedCustodyHistory:   abortedCustodyHistory,
		passwordChangeAbortedDiscovery:        n.EnablePasswordChangeAbortedCustodyDiscovery,
		passwordChangeUnclaimedDiscovery:      n.EnablePasswordChangeUnclaimedInputDiscovery,
		passwordChangeInputObservationHistory: n.EnablePasswordChangeAbortedCustodyDiscovery || n.EnablePasswordChangeUnclaimedInputDiscovery || n.RetainPasswordChangeUnclaimedInputDiscoveryHistory || n.PasswordCompletion != nil,
		passwordResetOutputHistory:            n.EnablePasswordResetCompletionOutputSweep || n.RetainPasswordResetCompletionOutputSweepHistory || durableResetOutputHistory,
		passwordResetOutputDurableHistory:     durableResetOutputHistory, passwordResetOutputDurable: n.EnablePasswordResetCompletionOutputDurableProgress,
		passwordResetOutputs: passwordResetOutputs,
		// The phone guard requires this existing email-request guard/index as
		// immutable predecessors; retaining them never enables email dispatch.
		resetRequestOutputHistory:        n.resetRequestOutputHistorySelected() || n.phoneResetRequestOutputHistorySelected(),
		resetRequestOutputDurableHistory: durableResetRequestOutputHistory,
		resetRequestOutputDurable:        n.EnablePasswordResetRequestOutputDurableProgress,
		resetRequestOutputs:              resetRequestOutputs,
		phoneResetOutputHistory:          n.phoneResetOutputHistorySelected(), phoneResetOutputs: phoneResetOutputs,
		phoneResetOutputDurableHistory: durablePhoneResetOutputHistory, phoneResetOutputDurable: n.EnablePhoneResetCompletionOutputDurableProgress,
		phoneResetRequestOutputHistory: n.phoneResetRequestOutputHistorySelected(), phoneResetRequestOutputs: phoneResetRequestOutputs,
		phoneResetRequestOutputDurableHistory: n.EnablePhoneResetRequestOutputDurableProgress || n.RetainPhoneResetRequestOutputDurableProgressHistory,
		phoneResetRequestOutputDurable:        n.EnablePhoneResetRequestOutputDurableProgress,
		phoneResetRequestInputHistory:         n.phoneResetRequestInputHistorySelected(), phoneResetRequestInputs: phoneResetRequestInputs,
		phoneResetHistoricalInputHistory: n.phoneResetHistoricalInputHistorySelected(), phoneResetHistoricalInputs: phoneResetHistoricalInputs,
		phoneResetHistoricalDiscoveryHistory: n.phoneResetHistoricalDiscoveryHistorySelected(), phoneResetHistoricalDiscovery: n.EnablePhonePasswordResetRequestHistoricalInputDiscovery,
		phoneResetModernInputHistory: n.phoneResetModernInputHistorySelected(), phoneResetModernInputs: phoneResetModernInputs,
		signupOutputHistory: n.EnableSignupOutputErasure || n.RetainSignupOutputErasureHistory,
		signupOutputEnabled: n.EnableSignupOutputErasure,
		// The phone input guard extends this history without enabling signup dispatch.
		signupInputHistory:      n.EnableSignupInputErasure || n.RetainSignupInputErasureHistory || n.phoneResetRequestInputHistorySelected(),
		signupInputEnabled:      n.EnableSignupInputErasure,
		passwordMaterialHistory: n.passwordMaterialHistoryMode(), passwordMaterial: material,
		passwordSigninRecordHistory: n.passwordSigninRecordHistoryMode(), passwordSigninRecords: signinRecords,
		passwordReauthenticationRecordHistory: n.passwordReauthenticationRecordHistoryMode(), passwordReauthenticationRecords: reauthenticationRecords,
		passwordMFAPrimaryHistory: n.passwordMFAPrimaryHistoryMode(), passwordMFAPrimaries: mfaPrimaries,
		mfaContinuationScopeHistory:   n.EnableMFAContinuationScopeSweep || n.RetainMFAContinuationScopeSweepHistory,
		mfaContinuationScopeSelection: continuationScopes,
		mfaMaterialCleanupHistory:     n.EnableMFAMaterialCleanup || n.RetainMFAMaterialCleanupHistory,
		mfaMaterialCleanup:            mfaMaterial,
		mfaCompletion:                 mfaCompletion,
		deliveryCompletion:            deliveryCompletion,
		authorization:                 authorizationOwner, authorizationApplication: authorizationApplication, authorizationCacheApplication: authorizationCacheApplication,
		audit: auditOwner, auditApplication: auditApplication,
		passwordCompletion:            passwordCompletion,
		totpUnattachedOutputCleanup:   unattachedTOTP,
		totpUnattachedOutputSelection: unattachedSelection,
		passwordChangeOutputs:         passwordChangeOutputs, passwordSelection: passwordpg.UserAnonymizeMaterialSelection{
			Contract: n.ConsumerContracts["identity/password"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		}}
	// Any other owner application selects the shared chain, and settlement
	// then needs identity/email's and identity/phone's applications too:
	// compose them with it.
	chain := state.ownerApplicationsComposed()
	state.emailApplication = state.emailApplication || chain
	state.phoneApplication = state.phoneApplication || chain
	if err := state.requireLaneOwnerApplications(); err != nil {
		return nil, err
	}
	return state, nil
}

// UserAnonymization returns the explicitly selected native admin handle.
func (f FeatureSet) UserAnonymization() (*UserAnonymizationService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.userAnonymization == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationService{state: f.state}, nil
}

// Prepare reads the exact target versions after authenticating the current
// administrator's cookie/synchronizer and checking current policy. It neither
// reserves a command nor unlocks mutation. Retain the returned command for
// VerifyPassword and Request; recovery uses its original binding.
func (s *UserAnonymizationService) Prepare(ctx context.Context, input AdminUserAnonymizeIntent, current AdminUserAnonymizeSession) (identity.Command, error) {
	ctx, done, n, err := s.enter(ctx, input.TenantID)
	if err != nil {
		return identity.Command{}, err
	}
	defer done()
	_, actor, err := authenticateAdminPasswordTOTPCookie(ctx, n.sessions, n.clock, n.csrf, input.TenantID, current.Cookie, current.CSRF)
	if err != nil {
		return identity.Command{}, err
	}
	binding := identity.CommandBinding{CommandID: input.CommandID, TenantID: input.TenantID, UserID: input.TargetID, ActorID: identity.ActorID(actor),
		ActorKind: authorization.SubjectUser, OperationID: identity.UserAnonymizeOperation, SchemaID: identity.UserAnonymizeSchema, SchemaVersion: 1,
		PolicyID: n.policyID, PolicyVersion: n.revision, CorrelationID: input.CorrelationID}
	return n.native.Prepare(ctx, binding, input.Reason, n.caller(binding))
}

// VerifyPassword issues a fresh proof for this exact typed command. The service
// derives purpose, action, audience and caller; no request context grants itself
// administrative scope. Reuse the exact original command for Request.
func (s *UserAnonymizationService) VerifyPassword(ctx context.Context, command identity.Command, input password.CookieVerificationRequest) (password.VerificationResult, error) {
	spec, ok := command.UserAnonymize()
	if !ok {
		return password.VerificationResult{}, identity.InvalidInputError{Field: "user_anonymize"}
	}
	ctx, done, n, err := s.enter(ctx, spec.Binding.TenantID)
	if err != nil {
		return password.VerificationResult{}, err
	}
	defer done()
	if spec.Binding.PolicyID != n.policyID {
		return password.VerificationResult{}, identity.ForbiddenError{}
	}
	if err := n.authenticate(ctx, spec.Binding, AdminUserAnonymizeSession{Cookie: input.Request.Session, CSRF: input.CSRFToken}); err != nil {
		return password.VerificationResult{}, err
	}
	return n.verifyBoundPassword(ctx, command, spec.Binding, input)
}

func (n *userAnonymizationState) verifyBoundPassword(ctx context.Context, command identity.Command, binding identity.CommandBinding, input password.CookieVerificationRequest) (password.VerificationResult, error) {
	input.Request.TenantID = binding.TenantID
	input.Request.Target = password.VerificationTarget{Purpose: "identity.password.verify", Action: identity.UserAnonymizeOperation, Audience: n.audience}
	input.Request.Caller = n.caller(binding)
	return n.verifier.VerifyUserAnonymize(ctx, input, command)
}

// Request atomically denies target authority and opens pending cleanup. It
// accepts only the native password proof for the exact typed command.
func (s *UserAnonymizationService) Request(ctx context.Context, command identity.Command, original AdminUserAnonymizeSession, proof auth.ReauthenticationProof) (identity.CommandResult, error) {
	spec, ok := command.UserAnonymize()
	if !ok {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "user_anonymize"}
	}
	ctx, done, n, err := s.enter(ctx, spec.Binding.TenantID)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	if spec.Binding.PolicyID != n.policyID {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	if err := n.authenticate(ctx, spec.Binding, original); err != nil {
		return identity.CommandResult{}, err
	}
	return n.native.Request(ctx, command, passwordpg.UserAnonymizePrimaryRequest{
		Session: original.Cookie, Proof: proof, Caller: n.caller(spec.Binding), CSRFToken: original.CSRF,
	})
}

// Recover reauthenticates the current administrator cookie and checks current
// policy before disclosing the exact original pending receipt. It takes no
// password proof and never starts or replays a mutation.
func (s *UserAnonymizationService) Recover(ctx context.Context, binding identity.CommandBinding, current AdminUserAnonymizeSession) (identity.CommandResult, error) {
	ctx, done, n, err := s.enter(ctx, binding.TenantID)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	if err := n.authenticate(ctx, binding, current); err != nil {
		return identity.CommandResult{}, err
	}
	return n.native.Recover(ctx, binding, n.caller(binding))
}

// Status reads the exact pending cascade using the administrator's current
// ordinary cookie and synchronizer and the current native disclosure policy.
// EnablePendingStatus must be selected on the initialized graph. A recorded
// owner application is not proof of data removal or terminalization.
func (s *UserAnonymizationService) Status(ctx context.Context, binding identity.CommandBinding, current AdminUserAnonymizeSession) (kernel.UserAnonymizeStatus, error) {
	ctx, done, n, err := s.enter(ctx, binding.TenantID)
	if err != nil {
		return kernel.UserAnonymizeStatus{}, err
	}
	defer done()
	if !n.pendingStatus {
		return kernel.UserAnonymizeStatus{}, identity.UnavailableError{}
	}
	if err := n.authenticate(ctx, binding, current); err != nil {
		return kernel.UserAnonymizeStatus{}, err
	}
	return n.native.Status(ctx, binding, n.caller(binding))
}

func (n *userAnonymizationState) authenticate(ctx context.Context, binding identity.CommandBinding, current AdminUserAnonymizeSession) error {
	_, actor, err := authenticateAdminPasswordTOTPCookie(ctx, n.sessions, n.clock, n.csrf, binding.TenantID, current.Cookie, current.CSRF)
	if err != nil {
		return err
	}
	if identity.ActorID(actor) != binding.ActorID {
		return identity.ForbiddenError{}
	}
	return nil
}

func (s *UserAnonymizationService) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *userAnonymizationState, error) {
	if s == nil || s.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	w, done, err := (composedPasswordReset{state: s.state}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	n := s.state.features.userAnonymization
	if n == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return w, done, n, nil
}

func (n *userAnonymizationState) caller(b identity.CommandBinding) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(n.revision), Request: authorization.Request{
		Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.ActorID)},
		Action: identity.UserAnonymizeOperation, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)},
		Environment: authorization.Environment{Time: n.clock.Now().UTC()},
	}}
}

// eraseAbortedPasswordPreparations is implied whenever user anonymization is
// composed with any feature that executes a reset, phone reset or email-OTP
// reset completion or admin password set: the identity/password consumer
// cannot settle while their aborted preparation is retained. It is applied
// to the password reset and password signin coordinators that execute them,
// installs the exemption migration, and Initialize refuses until it is live.
// eraseExpiredRequestInputs is implied whenever user anonymization is
// composed with administrative password set: the identity/password consumer
// cannot settle while a never-started keyed set's sealed input is retained.
// It is applied to the admin password set coordinator, installs the
// request-key expiry, shared guard split and expiry input histories, and
// Initialize and readiness refuse until it is live.
func (c StoreConfiguration) eraseExpiredRequestInputs() bool {
	return c.UserAnonymization != nil && c.AdminPasswordSet != nil
}

func (c StoreConfiguration) eraseAbortedPasswordPreparations() bool {
	return c.UserAnonymization != nil && (c.PasswordReset != nil || c.EmailOTPReset != nil || c.PhonePasswordReset != nil || c.AdminPasswordSet != nil)
}

// retainResetCompletionDeclarations is implied whenever a feature that
// executes a reset, phone reset or email-OTP reset completion is composed:
// only a completion that retained its declaration can be rolled back by the
// abandoned completion reconcilers once lost before its final plan attached.
// It is applied to the password reset and password signin coordinators that
// execute them, installs the counter preparation history and the declaration
// widening after every selected reset output history, and Initialize and
// readiness refuse until it is live.
func (c StoreConfiguration) retainResetCompletionDeclarations() bool {
	return c.PasswordReset != nil || c.EmailOTPReset != nil || c.PhonePasswordReset != nil
}

// validateUserAnonymizationOneTap requires the One Tap worker exactly when
// One Tap is composed: its user-bound link custody must be erased, never
// silently left behind.
func validateUserAnonymizationOneTap(c StoreConfiguration) error {
	if c.UserAnonymization != nil && (c.OneTap != nil) != (c.UserAnonymization.OneTap != nil) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_onetap"}
	}
	return nil
}
