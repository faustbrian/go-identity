package reference

import (
	"crypto/subtle"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// SessionConfiguration selects native primary reads and self
// signout, without HTTP. Native freezes the authority profile, lookup keys,
// clock, policy and transaction bounds. Validation.Clock must be absent so the
// graph supplies Execution.Clock to both reading and mutation. CSRFKeys selects
// cookie signout; an empty slice disables it, never enables legacy cookie
// mutation. Bearer signout has no cookie fallback. Resources/callbacks remain
// borrowed, bounded and concurrent-safe. Construction performs no IO.
// The retained deployment selects its verified profile; configured OTP and
// magic-link consuming issuers add their own native read and revoke profiles.
// Explicit passkey-only composition admits only its native passkey provenance.
// Selected MagicLink.TOTP additionally composes current confirmed factor
// authority into both paths; MFA never falls back to a single-factor profile.
// Every selected issuer shares the store, deployment, policy namespace, audience
// and readable lookup custody. Cookie-producing issuers also share the cookie
// policy and their optional signout CSRF keys. Explicit native password bearer
// issuance instead requires zero cookie and CSRF configuration.
type SessionConfiguration struct {
	Native   sessionpg.SignOutServiceConfig
	CSRFKeys []session.CSRFKey
	// Cache selects only ordinary reads; native protected operations retain
	// primary authority. Construction validates without connecting to Valkey.
	Cache *SessionCacheConfiguration
	// CanonicalLifecycleHistory retains the existing shared canonical outbox
	// expansion after selected session HTTP publication is disabled. Install it
	// through the upstream native runner and the same identity_outbox ledger;
	// it enables no route, event consumer or cache authority by itself.
	CanonicalLifecycleHistory bool
	// CanonicalCacheHistory retains the optional original revocation-row
	// checkpoint expansion after cache consumption is disabled. Install through
	// CanonicalSessionCacheMigrationSource after the Reference predecessor.
	// It requires CanonicalLifecycleHistory and grants no cache authority.
	CanonicalCacheHistory bool
	// CanonicalFamilyCacheHistory retains the original native family-row
	// checkpoint expansion. Requires RotationHistory and CanonicalLifecycleHistory
	// and must remain selected after disabling the trusted worker.
	CanonicalFamilyCacheHistory bool
	// CanonicalFamilyCache opts into the original guarded canonical family
	// action and graph-owned cache confirmation, independently of single revoke.
	CanonicalFamilyCache *SessionFamilyCacheConfiguration
	// Stateless opts into native issuance for read-only offline compatibility.
	// Leave Source, Clock and Audience unset: the graph supplies them from its
	// primary cookie-session owner. No HTTPS route or fallback is selected.
	Stateless *session.StatelessSessionConfig
	// Passkey admits the explicitly configured native passkey issuer into common
	// reads and signout. False retains the separate Passkeys handle only.
	Passkey bool
	// RotationHistory selects the existing session-rotation storage without
	// enabling HTTP refresh. Retain it when disabling a native worker that
	// required it; installed history is not a runtime feature flag.
	RotationHistory bool
	// RotationSnapshotAnonymizationHistory retains the validated disposition
	// and native indexes. It requires RotationHistory and enables neither the
	// cleanup worker nor HTTP refresh. Retain the history after installation.
	RotationSnapshotAnonymizationHistory bool
	// TransferIssuancePredecessor selects the exact installed, validated
	// issuance purpose constraint that transfer extends. Retain it when
	// disabling HTTP transfer; forward migration history is not a feature flag.
	TransferIssuancePredecessor string
	// BearerIssuanceHistory retains the optional native alias history. It
	// enables no HTTP or bearer lookup by itself; keep it after installation.
	BearerIssuanceHistory bool
	// AccountSetHistory retains the optional account-set and effect tables.
	// Keep it selected after installation even when AccountSets is disabled.
	AccountSetHistory bool
	// AccountSetAnonymizationHistory retains the native subject index. It
	// requires AccountSetHistory and activates neither account switching nor
	// anonymization cleanup. Retain the history when disabling the worker.
	AccountSetAnonymizationHistory bool
	// DeviceHistory selects the shared session label and inventory history.
	// Keep it selected after installation even when inventory routes are off.
	DeviceHistory bool
	// RevokeSetHistory retains the native bounded set receipt and selection
	// index. Installing it alone enables no mutation or HTTP operation.
	RevokeSetHistory bool
	// UpdateSnapshotAnonymizationHistory retains the paired disposition and
	// native subject index. It requires DeviceHistory and enables neither the
	// worker nor HTTP. Retain the history after installation.
	UpdateSnapshotAnonymizationHistory bool
	// OrganizationSelectionHistory retains the session-owned selection history
	// after the native organization selection feature is disabled.
	OrganizationSelectionHistory bool
	// OrganizationSelectionAnonymizationHistory retains the disposition and
	// native index for OrganizationSelectionHistory. It does not enable active
	// organization selection, anonymization cleanup or HTTP routes.
	OrganizationSelectionAnonymizationHistory bool
	// SSORecoverySessionHistory retains the native recovery-only session and
	// one-use storage without selecting SSO enforcement or recovery workflows.
	SSORecoverySessionHistory bool
	// SSORecoverySessionAnonymizationHistory retains the disposal and recipient
	// index. It requires SSORecoverySessionHistory and does not activate cleanup.
	SSORecoverySessionAnonymizationHistory bool
	// SSORecoveryPreAuthAnonymizationHistory retains the browser disposition
	// and index without enabling SSO recovery or cleanup. It requires the
	// original recovery-session history for redeemed browser flows.
	SSORecoveryPreAuthAnonymizationHistory bool
	// AccountSets enables the native ordinary-password account-set service.
	// It requires AccountSetHistory and does not expose any HTTP route.
	AccountSets *SessionAccountSetConfiguration
	// LastLoginMethodHistory retains the optional durable preference and erasure
	// history. Keep it selected after installation even when tracking is off.
	LastLoginMethodHistory bool
	// LastLoginMethod selects explicit consent and ordinary password-cookie
	// tracking. It requires the retained history. Cookie hints and HTTP routes
	// are configured separately and never imply consent.
	LastLoginMethod *session.LastLoginMethodPolicy
}

type sessionState struct {
	organizationSelectionAnonymization bool
	ssoRecoveryHistorySchema           string
	ssoRecoveryAnonymization           bool
	ssoRecoveryPreAuthAnonymization    bool

	reader                      *session.SessionService
	cache                       *sessionCacheState
	cookieCompanion             *sessionhttp.GetCookieCacheConfig
	stateless                   *session.StatelessSessionCodec
	bearer                      *session.SignOutService
	cookie                      *session.CookieSignOutService
	auditExportSession          *sessionpg.CookieRevokeOneExecutor
	revoke                      *sessionpg.RevokeOneExecutor
	config                      sessionpg.SignOutServiceConfig
	readerAudience              string
	refresh                     *sessionRefreshState
	rotationSnapshotSchema      string
	transferHistory             *sessionTransferHistory
	bearerIssuanceHistorySchema string
	accountSets                 *sessionpg.AccountSetExecutor
	accountSetSchema            string
	accountSetAnonymization     bool
	deviceHistorySchema         string
	updateSnapshotAnonymization bool
	organizationSelectionSchema string
	selfDevices                 *session.ListService
	selfRevoke                  *sessionSelfRevokeState
	canonicalLifecycleHistory   bool
	canonicalCacheHistory       bool
	canonicalCacheRepository    sessionpg.Config
	familyCache                 *sessionFamilyCacheState
	selfRevokeSet               *sessionSelfRevokeSetState
	revokeSetHistorySchema      string
	selfDevicesClock            func() time.Time
	labelUpdate                 *sessionLabelUpdateState
	lastLoginHistorySchema      string
	lastLogin                   *sessionLastLoginMethodsState
}

func composeSession(c StoreConfiguration, d ReferenceDependencies, passkeyAuthority sessionpg.PasskeySessionAuthority, refresh sessionRefreshProfile) (*sessionState, error) {
	if err := validateCanonicalSessionCacheSelection(c); err != nil {
		return nil, err
	}
	if err := validateSessionFamilyCacheSelection(c); err != nil {
		return nil, err
	}
	if c.Session == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_session"}
	if d.PostgreSQL == nil {
		return nil, invalid
	}
	if c.Session.AccountSetAnonymizationHistory && !c.Session.AccountSetHistory {
		return nil, identity.InvalidInputError{Field: "reference_session_account_set_anonymization_history"}
	}
	if c.Session.UpdateSnapshotAnonymizationHistory && !c.Session.DeviceHistory {
		return nil, identity.InvalidInputError{Field: "reference_session_update_snapshot_anonymization_history"}
	}
	if c.Session.RotationSnapshotAnonymizationHistory && !c.Session.RotationHistory {
		return nil, identity.InvalidInputError{Field: "reference_session_rotation_snapshot_anonymization_history"}
	}
	if c.Session.OrganizationSelectionAnonymizationHistory && !c.Session.OrganizationSelectionHistory {
		return nil, identity.InvalidInputError{Field: "reference_session_organization_selection_anonymization_history"}
	}
	if c.Session.SSORecoverySessionAnonymizationHistory && !c.Session.SSORecoverySessionHistory {
		return nil, identity.InvalidInputError{Field: "reference_session_sso_recovery_anonymization_history"}
	}
	if c.Session.SSORecoveryPreAuthAnonymizationHistory && !c.Session.SSORecoverySessionHistory {
		return nil, identity.InvalidInputError{Field: "reference_session_sso_preauth_anonymization_history"}
	}
	n, o := c.Session.Native, c.OTP
	e := n.Execution
	if c.Session.RotationHistory {
		var signinSchema string
		if o != nil && o.Signin != nil {
			signinSchema = o.Signin.Session.Schema
		} else if c.PasswordSignin != nil {
			signinSchema = c.PasswordSignin.Native.Session.Schema
		}
		if signinSchema == "" || signinSchema != e.Repository.Schema {
			return nil, invalid
		}
	}
	if n.Validation.Clock != nil {
		return nil, invalid
	}
	if o == nil {
		if c.Passkey == nil || c.Passkey.Standalone == nil || !c.Session.Passkey || e.Repository.MaximumDuration > n.MaximumDuration || e.Coordinator.MaximumDuration > n.MaximumDuration {
			return nil, invalid
		}
	} else if e.Profile.GlobalAuthorityID != o.Store.GlobalAuthorityID || e.Profile.PolicyNamespace != o.Store.UserPolicyNamespace || o.Signin != nil && e.Repository.Schema != o.Signin.Session.Schema || e.Repository.MaximumDuration > o.Timeout || e.Coordinator.MaximumDuration > o.Timeout || n.MaximumDuration > o.Timeout || e.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(e.Authorization, o.RequestKeys.Policy.Authorization) {
		return nil, invalid
	}
	selection, err := sessionAdmissionSelection(c)
	if err != nil {
		return nil, invalid
	}
	validation := n.Validation
	validation.Clock = e.Clock
	var mfa *sessionpg.MagicLinkAdmissionConfig
	var passwordMFA *sessionpg.IdentifierAdmissionConfig
	var trustedDevicePassword *sessionpg.IdentifierAdmissionConfig
	var passkey *sessionpg.PasskeySessionAdmission
	var mfaPasskey *sessionpg.MFAPasskeySessionAdmission
	if c.Session.Passkey {
		if c.Passkey == nil || passkeyAuthority == nil || !sessionIssuanceMatches(*c.Session, c.Passkey.Issuer, c.Passkey.CSRF) {
			return nil, invalid
		}
		passkey = &sessionpg.PasskeySessionAdmission{Profile: sessionpg.PasskeyAdmissionConfig{GlobalAuthorityID: e.Profile.GlobalAuthorityID, PolicyNamespace: e.Profile.PolicyNamespace, Audience: e.Profile.Audience, RPNamespace: c.Passkey.RPNamespace}, Authority: passkeyAuthority}
		if c.Passkey.TOTP != nil {
			mapping, ok := passkeyAuthority.(sessionpg.MFAPasskeySessionAuthority)
			if !ok {
				return nil, invalid
			}
			mfaPasskey = &sessionpg.MFAPasskeySessionAdmission{Profile: passkey.Profile, Authority: mapping}
		}
	}
	if c.MagicLink != nil && c.MagicLink.TOTP != nil {
		if selection.MagicLink == nil || c.MagicLink.Consume == nil || c.MagicLink.Consume.MFA == nil || !c.MagicLink.Request.MFAContinuation {
			return nil, invalid
		}
		profile := *selection.MagicLink
		mfa = &profile
	}
	if c.PasswordSignup != nil && c.PasswordSignup.VerificationTOTP != nil {
		if c.PasswordSignup.VerificationSignin == nil || c.PasswordSignup.VerificationSignin.TOTP == nil || selection.MagicLink == nil {
			return nil, invalid
		}
		// Both native origins retain verified-email-grant plus actual-factor
		// session vocabulary. This selects reading/revocation, not magic-link login.
		profile := c.PasswordSignup.VerificationSignin.Profile
		if mfa != nil && *mfa != profile || profile != *selection.MagicLink {
			return nil, invalid
		}
		mfa = &profile
	}
	if c.PasswordSignin != nil && (c.PasswordSignin.TOTP != nil || c.PasswordSignin.Recovery != nil || c.PasswordSignin.OTP != nil || c.SecurityKeys != nil && c.SecurityKeys.Completion != nil) {
		if c.PasswordSignin.MFA == nil || selection.Verified == nil {
			return nil, invalid
		}
		profile := c.PasswordSignin.Native.Profile
		if profile != *selection.Verified {
			return nil, invalid
		}
		passwordMFA = &profile
	}
	if p := c.PasswordSignin; p != nil && p.TrustedDeviceUse != nil {
		if p.TOTP == nil || passwordMFA == nil || p.Native.Transport != password.CookieSignin {
			return nil, invalid
		}
		trustedDevicePassword = passwordMFA
	}
	if u := c.Username; u != nil && u.TOTP != nil {
		if !u.Signin || c.PasswordSignin == nil || selection.Verified == nil {
			return nil, invalid
		}
		// Username's original primary remains password authentication. Select
		// its actual MFA session reader/revoker without enabling email MFA login.
		profile := c.PasswordSignin.Native.Profile
		if profile != *selection.Verified || passwordMFA != nil && *passwordMFA != profile {
			return nil, invalid
		}
		passwordMFA = &profile
	}
	if p := c.PhoneSignin; p != nil && p.TOTP != nil {
		if c.PasswordSignin == nil || selection.Verified == nil {
			return nil, invalid
		}
		// Phone comparison retains password authentication plus actual TOTP.
		// Its sessions need native factor reads/revocation even when email MFA
		// login is deliberately unselected.
		profile := c.PasswordSignin.Native.Profile
		if profile != *selection.Verified || passwordMFA != nil && *passwordMFA != profile {
			return nil, invalid
		}
		passwordMFA = &profile
	}
	var mfaPhoneOTP *sessionpg.MagicLinkAdmissionConfig
	if p := c.PhoneOTPSignin; p != nil && p.TOTP != nil {
		if selection.OTP == nil {
			return nil, invalid
		}
		// SMS-code plus TOTP sessions keep OTP provenance; select their native
		// reader/revoker without enabling magic-link or password MFA login.
		profile := sessionpg.MagicLinkAdmissionConfig(*selection.OTP)
		mfaPhoneOTP = &profile
	}
	var enterprise *sessionpg.SSOOIDCSessionAdmission
	var enterpriseOAuth2 *sessionpg.SSOOAuth2SessionAdmission
	var enterpriseSAML *sessionpg.SSOSAMLSessionAdmission
	if c.EnterpriseOIDC != nil || c.EnterpriseOAuth2 != nil || c.EnterpriseSAML != nil {
		if c.Organization == nil {
			return nil, invalid
		}
		authority, err := organizationpg.NewRepository(d.PostgreSQL, c.Organization.Repository)
		if err != nil {
			return nil, err
		}
		profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: e.Profile.GlobalAuthorityID, PolicyNamespace: e.Profile.PolicyNamespace,
			Audience: e.Profile.Audience, CredentialKind: identity.CredentialProvider, CredentialOwner: "sso"}
		if c.EnterpriseOIDC != nil {
			profile.AuthenticationMethod = "sso-oidc"
			enterprise = &sessionpg.SSOOIDCSessionAdmission{Profile: profile, Authority: authority}
		}
		if c.EnterpriseOAuth2 != nil {
			profile.AuthenticationMethod = "sso-oauth2"
			enterpriseOAuth2 = &sessionpg.SSOOAuth2SessionAdmission{Profile: profile, Authority: authority}
		}
		if c.EnterpriseSAML != nil {
			profile.AuthenticationMethod = "sso-saml"
			enterpriseSAML = &sessionpg.SSOSAMLSessionAdmission{Profile: profile, Authority: authority}
		}
	}
	var organizationPassword *sessionpg.OrganizationPasswordSessionAdmission
	if c.Organization != nil && c.Organization.ActiveSelection {
		if selection.Verified == nil {
			return nil, invalid
		}
		authority, err := organizationpg.NewRepository(d.PostgreSQL, c.Organization.Repository)
		if err != nil {
			return nil, err
		}
		organizationPassword = &sessionpg.OrganizationPasswordSessionAdmission{Profile: *selection.Verified, Authority: authority}
	}
	readerConfig := sessionpg.SelectedSessionServiceConfig{Repository: e.Repository, Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: selection,
		MFAMagicLink: mfa, MFAPhoneOTP: mfaPhoneOTP, MFAPassword: passwordMFA, TrustedDevicePassword: trustedDevicePassword, Passkey: passkey, MFAPasskey: mfaPasskey,
		SSOOIDC: enterprise, OrganizationPassword: organizationPassword, OrganizationMFAPassword: organizationPassword != nil && passwordMFA != nil}, Validation: validation}
	var reader *session.SessionService
	switch {
	case enterpriseSAML != nil:
		reader, err = sessionpg.NewSelectedSessionServiceWithSSOSAML(d.PostgreSQL, readerConfig, *enterpriseSAML, enterpriseOAuth2)
	case enterpriseOAuth2 != nil:
		reader, err = sessionpg.NewSelectedSessionServiceWithSSOOAuth2(d.PostgreSQL, readerConfig, *enterpriseOAuth2)
	default:
		reader, err = sessionpg.NewSelectedSessionService(d.PostgreSQL, readerConfig)
	}
	if err != nil {
		return nil, invalid
	}
	execution := sessionpg.RevokeOneExecutorConfig{Execution: e, Sessions: reader, Admission: &selection, MFAMagicLink: mfa, MFAPhoneOTP: mfaPhoneOTP, MFAPassword: passwordMFA, Passkey: passkey, MFAPasskey: mfaPasskey, SSOOIDC: enterprise, OrganizationPassword: organizationPassword, OrganizationMFAPassword: organizationPassword != nil && passwordMFA != nil}
	execution.CanonicalCacheCheckpoint = c.Session.Cache != nil && c.Session.Cache.CanonicalLifecycle
	if selection.Verified == nil && selection.OAuth == nil && selection.OTP == nil && selection.MagicLink == nil {
		execution.Admission = nil
	}
	revoke, err := sessionpg.NewRevokeOneExecutor(d.PostgreSQL, execution)
	if err != nil {
		return nil, invalid
	}
	policy := session.SignOutConfig{Cookie: n.Cookie, PolicyID: e.PolicyID, PolicyVersion: e.PolicyVersion, MaximumDuration: n.MaximumDuration}
	bearer, err := session.NewSignOutService(reader, revoke, policy)
	if err != nil {
		return nil, invalid
	}
	state := &sessionState{reader: reader, bearer: bearer, revoke: revoke, config: n, readerAudience: n.Validation.Audience, canonicalLifecycleHistory: c.Session.CanonicalLifecycleHistory}
	state.canonicalCacheHistory = c.Session.CanonicalCacheHistory
	if state.canonicalCacheHistory {
		// Preserve only the native scalar repository profile; transport config
		// below deliberately drops the caller-owned execution/key/policy graph.
		state.canonicalCacheRepository = e.Repository
	}
	if c.Session.BearerIssuanceHistory {
		state.bearerIssuanceHistorySchema = e.Repository.Schema
	}
	if c.Session.RevokeSetHistory {
		state.revokeSetHistorySchema = e.Repository.Schema
	}
	state.selfRevokeSet, err = composeSessionSelfRevokeSet(c, d, reader, sessionSetEnterprise{oidc: enterprise, oauth2: enterpriseOAuth2, saml: enterpriseSAML})
	if err != nil {
		return nil, err
	}
	if c.Session.RotationSnapshotAnonymizationHistory {
		state.rotationSnapshotSchema = e.Repository.Schema
	}
	state.stateless, err = composeStatelessSession(c, reader)
	if err != nil {
		return nil, err
	}
	if predecessor := c.Session.TransferIssuancePredecessor; predecessor != "" {
		state.transferHistory = &sessionTransferHistory{schema: e.Repository.Schema, predecessor: predecessor}
	}
	if c.Session.AccountSetHistory {
		state.accountSetSchema = e.Repository.Schema
		state.accountSetAnonymization = c.Session.AccountSetAnonymizationHistory
	}
	if c.Session.DeviceHistory {
		state.deviceHistorySchema = e.Repository.Schema
		state.updateSnapshotAnonymization = c.Session.UpdateSnapshotAnonymizationHistory
	}
	if c.Session.OrganizationSelectionHistory || organizationPassword != nil {
		state.organizationSelectionSchema = e.Repository.Schema
		state.organizationSelectionAnonymization = c.Session.OrganizationSelectionAnonymizationHistory
	}
	if c.Session.SSORecoverySessionHistory {
		state.ssoRecoveryHistorySchema = e.Repository.Schema
		state.ssoRecoveryAnonymization = c.Session.SSORecoverySessionAnonymizationHistory
		state.ssoRecoveryPreAuthAnonymization = c.Session.SSORecoveryPreAuthAnonymizationHistory
	}
	if c.Session.LastLoginMethodHistory {
		state.lastLoginHistorySchema = e.Repository.Schema
	}
	state.lastLogin, err = composeSessionLastLoginMethods(c, d, state)
	if err != nil {
		return nil, err
	}
	state.labelUpdate, err = composeSessionLabelUpdate(c, d, reader)
	if err != nil {
		return nil, err
	}
	if h := c.HTTPSession; h != nil && h.SelfDeviceInventory {
		if !c.Session.DeviceHistory || h.Transport != session.CredentialCookie || h.AccountSessions {
			return nil, identity.InvalidInputError{Field: "reference_session_self_devices"}
		}
		maximum := min(n.MaximumDuration, 5*time.Second)
		if e.Repository.MaximumDuration > maximum {
			return nil, identity.InvalidInputError{Field: "reference_session_self_devices"}
		}
		pages, err := sessionpg.NewRepository(d.PostgreSQL, e.Repository)
		if err != nil {
			return nil, err
		}
		state.selfDevices, err = session.NewListService(reader, pages, session.ListConfig{
			Authorization: e.Authorization, PolicyRevision: authorization.Revision(e.PolicyVersion), MaximumDuration: maximum,
		})
		if err != nil {
			return nil, err
		}
		state.selfDevicesClock = e.Clock.Now
	}
	state.accountSets, err = composeSessionAccountSets(c, d)
	if err != nil {
		return nil, err
	}
	if len(c.Session.CSRFKeys) > 0 {
		var executor *sessionpg.CookieRevokeOneExecutor
		cookieExecution := execution
		cookieExecution.TrustedDevicePassword = trustedDevicePassword
		switch {
		case enterpriseSAML != nil:
			executor, err = sessionpg.NewCookieRevokeOneExecutorWithSSOSAML(d.PostgreSQL, cookieExecution, c.Session.CSRFKeys, *enterpriseSAML, enterpriseOAuth2)
		case enterpriseOAuth2 != nil:
			executor, err = sessionpg.NewCookieRevokeOneExecutorWithSSOOAuth2(d.PostgreSQL, cookieExecution, c.Session.CSRFKeys, *enterpriseOAuth2)
		default:
			executor, err = sessionpg.NewCookieRevokeOneExecutor(d.PostgreSQL, cookieExecution, c.Session.CSRFKeys)
		}
		if err != nil {
			return nil, invalid
		}
		base, err := session.NewSignOutService(reader, executor, policy)
		if err != nil {
			return nil, invalid
		}
		state.cookie, err = session.NewCookieSignOutService(base, c.Session.CSRFKeys)
		if err != nil {
			return nil, invalid
		}
		state.selfRevoke, err = composeSessionSelfRevoke(c, d, reader, executor)
		if err != nil {
			return nil, err
		}
		if c.AuditInvestigation != nil && c.AuditInvestigation.Export != nil {
			state.auditExportSession = executor
		}
	}
	state.refresh, err = composeSessionRefresh(c, d, reader, selection, passkey, refresh)
	if err != nil {
		return nil, err
	}
	state.familyCache, err = composeSessionFamilyCache(c, d)
	if err != nil {
		return nil, err
	}
	// Runtime services own frozen configuration. Retain only the cookie and
	// duration needed by transport, never another caller-owned key/policy graph.
	state.config = sessionpg.SignOutServiceConfig{Cookie: n.Cookie, MaximumDuration: n.MaximumDuration}
	state.cache, err = composeSessionCache(c.Session.Cache, n, reader, d.EnvelopeKeys)
	if err != nil {
		return nil, err
	}
	state.cookieCompanion, err = composeHTTPCookieCache(c, d, reader, n.Cookie)
	if err != nil {
		return nil, err
	}
	return state, nil
}

// Derive one explicit selection from actual consuming issuers. A request-only
// feature cannot enable authentication. Never try a second reader after denial,
// or give the revoker a broader method set than its primary reader.
func sessionAdmissionSelection(c StoreConfiguration) (sessionpg.SingleFactorSessionAdmissionConfig, error) {
	invalid := identity.InvalidInputError{Field: "reference_session"}
	deny := func() (sessionpg.SingleFactorSessionAdmissionConfig, error) {
		return sessionpg.SingleFactorSessionAdmissionConfig{}, invalid
	}
	if c.Session == nil {
		return deny()
	}
	if c.OTP == nil && c.PasswordSignin == nil {
		if !c.Session.Passkey || c.Passkey == nil || !sessionIssuanceMatches(*c.Session, c.Passkey.Issuer, c.Passkey.CSRF) {
			return deny()
		}
		// Passkey provenance has its own native admission owner. Selecting it
		// must not also admit an unconfigured password or email-OTP issuer.
		return sessionpg.SingleFactorSessionAdmissionConfig{}, nil
	}
	if c.OTP == nil || c.OTP.Signin == nil && c.PasswordSignin == nil {
		return deny()
	}
	n, e := *c.Session, c.Session.Native.Execution
	verified := sessionpg.IdentifierAdmissionConfig(e.Profile)
	common := sessionpg.OTPAdmissionConfig{GlobalAuthorityID: verified.GlobalAuthorityID, PolicyNamespace: verified.PolicyNamespace, Audience: verified.Audience}
	selected := sessionpg.SingleFactorSessionAdmissionConfig{Verified: &verified}
	if otp := c.OTP.Signin; otp != nil {
		if otp.Profile != common || otp.Session != e.Repository || !sessionIssuanceMatches(n, otp.Issuer, otp.CSRFKey) {
			return deny()
		}
		selected.OTP = &common
	}
	if c.PasswordSignin != nil {
		p := c.PasswordSignin.Native
		if p.Profile != verified || p.Session != e.Repository || !passwordSessionIssuanceMatches(n, p) {
			return deny()
		}
	}
	if m := c.MagicLink; m != nil && m.Consume != nil {
		profile := sessionpg.MagicLinkAdmissionConfig{GlobalAuthorityID: m.Request.GlobalAuthorityID, PolicyNamespace: m.Consume.PolicyNamespace, Audience: m.Request.Issuer.Audience}
		if sessionpg.OTPAdmissionConfig(profile) != common || m.Request.Session != e.Repository || !sessionIssuanceMatches(n, m.Consume.Issuer, m.Consume.CSRF) {
			return deny()
		}
		selected.MagicLink = &profile
	}
	if p := c.PasswordSignup; p != nil && p.VerificationSignin != nil {
		v := *p.VerificationSignin
		if sessionpg.OTPAdmissionConfig(v.Profile) != common || p.Native.Session != e.Repository || !sessionIssuanceMatches(n, v.Issuance, v.CSRFKey) {
			return deny()
		}
		profile := v.Profile
		selected.MagicLink = &profile
	}
	selectOAuth := false
	if social := c.SocialOAuth; social != nil && social.Signin != nil {
		completion := social.Signin.Completion
		if completion.PolicyNamespace != common.PolicyNamespace || completion.Audience != common.Audience || !sessionIssuanceMatches(n, completion.Issuer, completion.CSRF) {
			return deny()
		}
		selectOAuth = true
	}
	if oneTap := c.OneTap; oneTap != nil && oneTap.Completion != nil {
		completion := *oneTap.Completion
		if completion.PolicyNamespace != common.PolicyNamespace || completion.Audience != common.Audience || !sessionIssuanceMatches(n, completion.Issuer, completion.CSRF) {
			return deny()
		}
		// One Tap issues the same verified provider credential provenance,
		// without requiring the authorization-code sign-in service or route.
		selectOAuth = true
	}
	if selectOAuth {
		// #nosec G101 -- identifier-admission profile names, not credentials.
		profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: common.GlobalAuthorityID, PolicyNamespace: common.PolicyNamespace, Audience: common.Audience, AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth"}
		selected.OAuth = &profile
	}
	return selected, nil
}

func passwordSessionIssuanceMatches(n SessionConfiguration, p passwordpg.SigninConfig) bool {
	if p.Transport == password.CookieSignin {
		return sessionIssuanceMatches(n, p.Issuance, p.CSRFKey)
	}
	if p.Transport != password.BearerSignin || p.CSRFKey != (session.CSRFKey{}) || p.Issuance.Cookie != (session.CookiePolicy{}) {
		return false
	}
	// Native BearerSignin never issues synchronizer state. Other selected
	// cookie issuers still validate their own cookie/CSRF keys above; this
	// copied selection checks only the bearer's actual lookup custody.
	n.CSRFKeys = nil
	return sessionKeysMatch(n, p.Issuance.LookupKey, session.CSRFKey{})
}

func sessionIssuanceMatches(n SessionConfiguration, issuer session.IssuerConfig, csrf session.CSRFKey) bool {
	selected, err := n.Native.Cookie.DeletionAttributes()
	issued, issueErr := issuer.Cookie.DeletionAttributes()
	return err == nil && issueErr == nil && selected.String() == issued.String() && sessionKeysMatch(n, issuer.LookupKey, csrf)
}

// Compare opaque keys through their owned domain-separated digest APIs, not
// pointer identity or exposed material. This fixed public probe is neither an
// issued credential nor persisted state. Retained rotation keys may be added,
// but the current issuer's exact version/material must remain readable.
func sessionIssuerKeysMatch(n SessionConfiguration, p passwordpg.SigninConfig) bool {
	return sessionKeysMatch(n, p.Issuance.LookupKey, p.CSRFKey)
}

func sessionKeysMatch(n SessionConfiguration, lookup session.DigestKey, csrfKey session.CSRFKey) bool {
	const probe = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	token, err := session.ParseToken(probe)
	if err != nil {
		return false
	}
	expected, err := token.Digest(lookup, "reference-key-profile")
	if err != nil {
		return false
	}
	matched := false
	for _, key := range n.Native.Validation.LookupKeys {
		actual, err := token.Digest(key, "reference-key-profile")
		if err == nil && actual.KeyVersion == expected.KeyVersion && subtle.ConstantTimeCompare(actual.Sum[:], expected.Sum[:]) == 1 {
			matched = true
		}
	}
	if !matched {
		return false
	}
	if len(n.CSRFKeys) == 0 {
		return true
	}
	csrf, err := session.ParseCSRFToken(probe)
	if err != nil {
		return false
	}
	binding := session.CSRFBinding{TenantID: "reference-key-profile", SessionID: "reference-key-profile", SessionVersion: 1}
	state, err := csrf.Digest(csrfKey, binding)
	if err != nil {
		return false
	}
	for _, key := range n.CSRFKeys {
		if state.Check(binding, csrf, key) == nil {
			return true
		}
	}
	return false
}

// Format redacts native key and authority configuration.
func (SessionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.SessionConfiguration(redacted)")
}

// MarshalJSON denies implicit configuration export.
func (SessionConfiguration) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit text/map-key export.
func (SessionConfiguration) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }
