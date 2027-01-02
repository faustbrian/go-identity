package reference

import (
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	mfahttp "github.com/faustbrian/go-identity/http/mfa"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// HTTPMFAConfiguration explicitly selects the native magic-link/TOTP completion
// route. It requires its actual native TOTP and original pre-auth/device graph;
// no enrollment, trusted-device, OTP or recovery-code route is implied. Actor
// and revision match the trusted primary issuance/admission policy. Namespace
// and key select existing strict shared verification quotas, not MFA authority.
// Omit configuration to expose no route, OpenAPI operation or capability.
type HTTPMFAConfiguration struct {
	TOTPVerify bool
	// PasswordTOTPVerify independently selects password-primary completion.
	// When both are selected, X-MFA-Variant: password chooses its native owner.
	PasswordTOTPVerify bool
	// UsernameTOTPVerify selects the exact username/password-origin completion.
	// Singleton X-MFA-Variant: username is required even when selected alone.
	UsernameTOTPVerify bool
	// VerificationTOTPVerify independently selects original-signup verification
	// completion, always through singleton X-MFA-Variant: verification.
	VerificationTOTPVerify bool
	// PasskeyTOTPVerify independently selects original UV-passkey plus TOTP
	// completion, always through singleton X-MFA-Variant: passkey. It neither
	// enables signin transport nor accepts another primary's continuation.
	PasskeyTOTPVerify bool
	// PhoneOTPTOTPVerify independently selects original phone SMS-code plus
	// TOTP completion, always through singleton X-MFA-Variant: phone-otp. It
	// requires PhoneOTPSignin.TOTP, an OTP pre-auth CallbackURL and the same
	// ActorID as HTTPPhoneOTPSignin, and accepts no other primary's continuation.
	PhoneOTPTOTPVerify bool
	// OAuthTOTPVerify independently selects TOTP completion of an OAuth signin
	// that required MFA, always through singleton X-MFA-Variant: oauth. It
	// requires SocialOAuth.Signin.MFA and the HTTP social signin route, the
	// social signin origin and policy revision, and accepts no other
	// primary's continuation.
	OAuthTOTPVerify bool
	// PhonePasswordTOTPVerify independently selects verified-phone/password
	// plus TOTP completion, always through singleton X-MFA-Variant:
	// phone-password. It requires PhoneSignin.TOTP and HTTPPhoneSignin, and
	// accepts no other primary's continuation.
	PhonePasswordTOTPVerify bool
	// PasswordRecoveryUse independently selects original password recovery.
	PasswordRecoveryUse bool
	// OAuthRecoveryUse independently selects recovery-code completion of an
	// OAuth signin that required MFA, under X-MFA-Variant: oauth.
	OAuthRecoveryUse bool
	// PasswordOTPVerify independently selects the native original-send OTP owner.
	// It selects no enrollment, active step-up or alternate-method fallback.
	PasswordOTPVerify bool
	// PasswordOTPSend independently selects native keyed OTP login sending.
	PasswordOTPSend bool
	// PasswordSecurityKeyOptions independently selects security-key assertion
	// options for password-MFA continuations. It requires
	// SecurityKeys.Assertion and shares the delivery IP budget's limiter.
	PasswordSecurityKeyOptions bool
	// PasswordSecurityKeyVerify independently selects security-key login
	// completion for password-MFA continuations. It requires
	// SecurityKeys.Completion and the verification rate namespace.
	PasswordSecurityKeyVerify bool
	ActorID                   identity.ActorID
	PolicyRevision            authorization.Revision
	VerificationNamespace     string
	VerificationKey           [32]byte
}

type mfaHTTPState struct {
	config       HTTPMFAConfiguration
	preauth      MagicLinkPreAuthConfiguration
	cookie       session.CookiePolicy
	audience     string
	timeout      time.Duration
	rate         *identityhttp.ChallengeVerificationRateLimiter
	password     *passwordTOTPHTTPProfile
	username     *passwordTOTPHTTPProfile
	verification *passwordTOTPHTTPProfile
	passkey      *passwordTOTPHTTPProfile
	phoneOTP     *passwordTOTPHTTPProfile
	oauth        *passwordTOTPHTTPProfile
	// oauthRecovery is the OAuth signin's recovery-code completion route.
	oauthRecovery *passwordTOTPHTTPProfile
	phone         *passwordTOTPHTTPProfile
	recovery      *passwordTOTPHTTPProfile
	otp           *passwordTOTPHTTPProfile
	send          *passwordTOTPHTTPProfile
	delivery      *identityhttp.AuthRateLimiter
	securityKey   *passwordTOTPHTTPProfile
	keyVerify     *passwordTOTPHTTPProfile
}

type passwordTOTPHTTPProfile struct {
	origin, callback, audience string
	cookie                     session.CookiePolicy
	timeout                    time.Duration
	trustedDevice              bool
}

func composeMFAHTTP(c StoreConfiguration, base *preAuthHTTPState, rate *httpRateState) (*mfaHTTPState, error) {
	if err := requireOAuthMFAArms(c); err != nil {
		return nil, err
	}
	if c.HTTPMFA == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_mfa"}
	// Bearer completion has no HTTP form: a bearer sign-in graph refuses every
	// password MFA route, the username and verified-phone password primaries'
	// TOTP included, rather than delivering its session as a cookie.
	if c.PasswordSignin != nil && c.PasswordSignin.Native.Transport != password.CookieSignin && (c.HTTPMFA.PasswordTOTPVerify || c.HTTPMFA.UsernameTOTPVerify || c.HTTPMFA.PhonePasswordTOTPVerify || c.HTTPMFA.PasswordRecoveryUse || c.HTTPMFA.PasswordOTPVerify || c.HTTPMFA.PasswordOTPSend || c.HTTPMFA.PasswordSecurityKeyOptions || c.HTTPMFA.PasswordSecurityKeyVerify) {
		return nil, identity.InvalidInputError{Field: "reference_http_mfa_transport"}
	}
	if (!c.HTTPMFA.TOTPVerify && !c.HTTPMFA.PasswordTOTPVerify && !c.HTTPMFA.UsernameTOTPVerify && !c.HTTPMFA.VerificationTOTPVerify && !c.HTTPMFA.PasskeyTOTPVerify && !c.HTTPMFA.PhoneOTPTOTPVerify && !c.HTTPMFA.OAuthTOTPVerify && !c.HTTPMFA.PhonePasswordTOTPVerify && !c.HTTPMFA.PasswordRecoveryUse && !c.HTTPMFA.OAuthRecoveryUse && !c.HTTPMFA.PasswordOTPVerify && !c.HTTPMFA.PasswordOTPSend && !c.HTTPMFA.PasswordSecurityKeyOptions && !c.HTTPMFA.PasswordSecurityKeyVerify) || base == nil || base.device == nil || rate == nil || c.HTTPRate == nil {
		return nil, invalid
	}
	h := *c.HTTPMFA
	out := &mfaHTTPState{config: h}
	if h.PasskeyTOTPVerify {
		if c.Passkey == nil || c.Passkey.TOTP == nil || c.Session == nil || !c.Session.Passkey {
			return nil, invalid
		}
		n, p := c.Session.Native.Execution, c.Passkey
		if p.Flow.Origin != base.deployment.Origin || p.Flow.ActorID != h.ActorID || p.Flow.PolicyVersion != uint64(h.PolicyRevision) || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
			return nil, invalid
		}
		out.passkey = &passwordTOTPHTTPProfile{origin: p.Flow.Origin, callback: p.Flow.CallbackURL, audience: n.Profile.Audience, cookie: p.Issuer.Cookie, timeout: p.TOTP.Completion.MaximumDuration}
	}
	if h.PhoneOTPTOTPVerify {
		profile, err := phoneOTPTOTPHTTPProfile(c, base, h)
		if err != nil {
			return nil, err
		}
		out.phoneOTP = profile
	}
	if h.OAuthTOTPVerify {
		profile, err := oauthTOTPHTTPProfile(c, base, h)
		if err != nil {
			return nil, err
		}
		out.oauth = profile
	}
	if h.OAuthRecoveryUse {
		if c.SocialOAuth == nil || c.SocialOAuth.Signin == nil || c.SocialOAuth.Signin.MFA == nil || c.SocialOAuth.Signin.MFA.Recovery == nil {
			return nil, identity.InvalidInputError{Field: "reference_http_mfa_oauth_recovery"}
		}
		profile, err := oauthTOTPHTTPProfile(c, base, h)
		if err != nil {
			return nil, err
		}
		profile.timeout = c.SocialOAuth.Signin.MFA.Recovery.MaximumDuration
		out.oauthRecovery = profile
	}
	if h.UsernameTOTPVerify {
		if c.Username == nil || !c.Username.Signin || c.Username.TOTP == nil || c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil {
			return nil, invalid
		}
		n, p := c.PasswordSignin.Native, *c.PasswordSignin.PreAuth
		if p.Origin != base.deployment.Origin || p.ActorID != h.ActorID || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
			return nil, invalid
		}
		out.username = &passwordTOTPHTTPProfile{origin: p.Origin, callback: p.CallbackURL, audience: n.Profile.Audience, cookie: n.Issuance.Cookie, timeout: c.Username.TOTP.Completion.MaximumDuration}
	}
	if h.PhonePasswordTOTPVerify {
		if c.PhoneSignin == nil || c.PhoneSignin.TOTP == nil || c.HTTPPhoneSignin == nil || c.HTTPPhoneSignin.ActorID != h.ActorID || c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil {
			return nil, invalid
		}
		n, p := c.PasswordSignin.Native, *c.PasswordSignin.PreAuth
		if p.Origin != base.deployment.Origin || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
			return nil, invalid
		}
		out.phone = &passwordTOTPHTTPProfile{origin: p.Origin, callback: p.CallbackURL, audience: n.Profile.Audience, cookie: n.Issuance.Cookie, timeout: c.PhoneSignin.TOTP.Completion.MaximumDuration, trustedDevice: c.PhoneSignin.selectsTrustedDeviceIssuance()}
	}
	if h.VerificationTOTPVerify {
		if c.PasswordSignup == nil || c.PasswordSignup.PreAuth == nil || c.PasswordSignup.VerificationSignin == nil || c.PasswordSignup.VerificationSignin.TOTP == nil || c.PasswordSignup.VerificationTOTP == nil {
			return nil, invalid
		}
		n, p := c.PasswordSignup.Native, *c.PasswordSignup.PreAuth
		if p.Origin != base.deployment.Origin || p.ActorID != h.ActorID || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
			return nil, invalid
		}
		selected := c.PasswordSignup.VerificationSignin
		out.verification = &passwordTOTPHTTPProfile{origin: p.Origin, callback: p.CallbackURL, audience: selected.Profile.Audience, cookie: selected.Issuance.Cookie, timeout: c.PasswordSignup.VerificationTOTP.MaximumDuration}
	}
	if h.TOTPVerify {
		if c.MagicLink == nil || c.MagicLink.TOTP == nil || c.MagicLink.PreAuth == nil || c.MagicLink.Consume == nil || c.MagicLink.Consume.MFA == nil || !c.MagicLink.Request.MFAContinuation {
			return nil, invalid
		}
		n, p := c.MagicLink.Request, *c.MagicLink.PreAuth
		if p.Origin != base.deployment.Origin || p.ActorID != h.ActorID || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
			return nil, invalid
		}
		out.preauth, out.cookie, out.audience, out.timeout = p, c.MagicLink.Consume.Issuer.Cookie, n.Issuer.Audience, c.MagicLink.TOTP.MaximumDuration
	}
	if h.PasswordTOTPVerify {
		profile, err := passwordTOTPHTTPProfileFor(c, base, h)
		if err != nil {
			return nil, err
		}
		out.password = profile
		if h.TOTPVerify && (profile.origin != out.preauth.Origin || profile.callback != out.preauth.CallbackURL || profile.audience != out.audience) {
			return nil, invalid
		}
	}
	if h.PasswordRecoveryUse {
		if c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.PasswordSignin.MFA == nil || c.PasswordSignin.Recovery == nil {
			return nil, invalid
		}
		n, p := c.PasswordSignin.Native, *c.PasswordSignin.PreAuth
		if p.Origin != base.deployment.Origin || p.ActorID != h.ActorID || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
			return nil, invalid
		}
		out.recovery = &passwordTOTPHTTPProfile{origin: p.Origin, callback: p.CallbackURL, audience: n.Profile.Audience, cookie: n.Issuance.Cookie, timeout: c.PasswordSignin.Recovery.MaximumDuration}
	}
	if h.PasswordOTPVerify || h.PasswordOTPSend {
		if c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.PasswordSignin.MFA == nil || c.PasswordSignin.OTP == nil {
			return nil, invalid
		}
		n, p := c.PasswordSignin.Native, *c.PasswordSignin.PreAuth
		if p.Origin != base.deployment.Origin || p.ActorID != h.ActorID || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
			return nil, invalid
		}
		profile := &passwordTOTPHTTPProfile{origin: p.Origin, callback: p.CallbackURL, audience: n.Profile.Audience, cookie: n.Issuance.Cookie, timeout: c.PasswordSignin.OTP.MaximumDuration}
		if h.PasswordOTPVerify {
			out.otp = profile
		}
		if h.PasswordOTPSend {
			out.send, out.delivery = profile, rate.limiter
		}
	}
	if h.PasswordSecurityKeyOptions {
		if c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.PasswordSignin.MFA == nil || c.SecurityKeys == nil || c.SecurityKeys.Assertion == nil {
			return nil, invalid
		}
		n, p := c.PasswordSignin.Native, *c.PasswordSignin.PreAuth
		if p.Origin != base.deployment.Origin || p.ActorID != h.ActorID || n.Coordinator.QueryPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion {
			return nil, invalid
		}
		out.securityKey, out.delivery = &passwordTOTPHTTPProfile{origin: p.Origin, callback: p.CallbackURL, audience: n.Profile.Audience, cookie: n.Issuance.Cookie, timeout: c.SecurityKeys.Assertion.Native.MaximumDuration}, rate.limiter
	}
	if h.PasswordSecurityKeyVerify {
		if c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.PasswordSignin.MFA == nil || c.SecurityKeys == nil || c.SecurityKeys.Completion == nil {
			return nil, invalid
		}
		n, p := c.PasswordSignin.Native, *c.PasswordSignin.PreAuth
		if p.Origin != base.deployment.Origin || p.ActorID != h.ActorID || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
			return nil, invalid
		}
		out.keyVerify = &passwordTOTPHTTPProfile{origin: p.Origin, callback: p.CallbackURL, audience: n.Profile.Audience, cookie: n.Issuance.Cookie, timeout: c.SecurityKeys.Completion.MaximumDuration}
	}
	if (authorization.DecisionContext{PolicyRevision: h.PolicyRevision, Request: authorization.Request{Tenant: "configuration", Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(h.ActorID)}, Action: "identity.mfa.totp-verify", Resource: authorization.Resource{Type: "identity.mfa-continuation", ID: "configuration"}}}).Validate() != nil {
		return nil, invalid
	}
	if h.TOTPVerify || h.PasswordTOTPVerify || h.UsernameTOTPVerify || h.VerificationTOTPVerify || h.PasskeyTOTPVerify || h.PhoneOTPTOTPVerify || h.OAuthTOTPVerify || h.PhonePasswordTOTPVerify || h.PasswordRecoveryUse || h.OAuthRecoveryUse || h.PasswordOTPVerify || h.PasswordSecurityKeyVerify {
		limiter, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: rate.backend, Namespace: h.VerificationNamespace, Key: h.VerificationKey, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration})
		if err != nil {
			return nil, invalid
		}
		out.rate = limiter
	}
	return out, nil
}

func (s *Server) mfaFeature(network identityhttp.NetworkConfig, f FeatureSet) (*identityhttp.Feature, error) {
	h := s.state.features.httpMFA
	enrollment, err := s.mfaEnrollmentHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	stepup, err := s.mfaActiveStepUpHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	otpStepUp, err := s.mfaOTPActiveStepUpHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	securityKeyStepUp, err := s.mfaSecurityKeyStepUpHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	regeneration, err := s.mfaRecoveryRegenerationHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	revoke, err := s.mfaTrustedDeviceRevokeHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	listing, err := s.mfaListHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	management, err := s.mfaFactorUpdateHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	disable, err := s.mfaDisableHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	adminRecoveryIssue, err := s.adminMFARecoveryIssueHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	adminReset, err := s.adminMFAResetHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	securityKeyOptions, err := s.mfaSecurityKeyOptionsHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	securityKeyVerify, err := s.mfaSecurityKeyVerifyHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	if h == nil && enrollment == nil && stepup == nil && otpStepUp == nil && regeneration == nil && revoke == nil && listing == nil && management == nil && disable == nil && adminRecoveryIssue == nil && adminReset == nil && securityKeyOptions == nil && securityKeyVerify == nil && securityKeyStepUp == nil {
		return nil, nil
	}
	// RP-initiated logout reads the session's synchronizer from its readable
	// cookie, so the password-primary MFA completions deliver it beside the
	// session exactly as password sign-in does when logout is selected.
	var logoutCSRF *session.CSRFCookiePolicy
	if issuer := s.state.features.oauthConfidentialOIDC; issuer != nil && issuer.transport != nil && issuer.logout != nil {
		policy := issuer.logout.config.CSRFCookie
		logoutCSRF = &policy
	}
	config := mfahttp.FeatureConfig{List: listing, Enable: enrollment, SecurityKeyOptions: securityKeyOptions, SecurityKeyVerify: securityKeyVerify, ActiveStepUp: stepup, OTPActiveStepUp: otpStepUp, SecurityKeyStepUp: securityKeyStepUp, RecoveryRegenerate: regeneration, TrustedDeviceRevoke: revoke, FactorUpdate: management, Disable: disable, AdminMFARecoveryIssue: adminRecoveryIssue, AdminMFAReset: adminReset}
	if h != nil && h.passkey != nil {
		owner, err := f.PasskeyTOTP()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.TOTPVerifyService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_passkey_totp"}
		}
		p := h.passkey
		config.PasskeyTOTPVerify = &mfahttp.TOTPVerifyConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout}
	}
	config.URI, err = s.mfaProvisioningHTTPConfig(network, f, enrollment)
	if err != nil {
		return nil, err
	}
	config.EnrollmentConfirmation, err = s.mfaConfirmationHTTPConfig(network, f, enrollment)
	if err != nil {
		return nil, err
	}
	if h != nil && h.phoneOTP != nil {
		owner, err := f.PhoneOTPTOTP()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.TOTPVerifyService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_phone_otp_totp"}
		}
		p := h.phoneOTP
		config.PhoneOTPTOTPVerify = &mfahttp.TOTPVerifyConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout}
	}
	if h != nil && h.oauth != nil {
		owner, err := f.OAuthTOTP()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.TOTPVerifyService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_oauth_totp"}
		}
		p := h.oauth
		config.OAuthTOTPVerify = &mfahttp.TOTPVerifyConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout}
	}
	if h != nil && h.phone != nil {
		owner, err := f.PhoneTOTP()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.TOTPVerifyService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_phone_totp"}
		}
		p := h.phone
		config.PhonePasswordTOTPVerify = &mfahttp.TOTPVerifyConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout, TrustedDevice: p.trustedDevice, LogoutCSRFCookie: logoutCSRF}
	}
	if h != nil && h.username != nil {
		owner, err := f.UsernameTOTP()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.TOTPVerifyService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_username_totp"}
		}
		p := h.username
		config.UsernameTOTPVerify = &mfahttp.TOTPVerifyConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout, LogoutCSRFCookie: logoutCSRF}
	}
	if h != nil && h.config.TOTPVerify {
		owner, err := f.MagicLinkTOTP()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.TOTPVerifyService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_mfa"}
		}
		selection := mfahttp.TOTPVerifyConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(h.preauth.Origin), CallbackURL: h.preauth.CallbackURL, SessionCookie: h.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: h.audience, Now: time.Now, MaximumDuration: h.timeout}
		config.TOTPVerify = &selection
	}
	if h != nil && h.password != nil {
		owner, err := f.PasswordTOTP()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.TOTPVerifyService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_mfa"}
		}
		p := h.password
		selection := mfahttp.TOTPVerifyConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout, TrustedDevice: p.trustedDevice, LogoutCSRFCookie: logoutCSRF}
		config.PasswordTOTPVerify = &selection
	}
	if h != nil && h.verification != nil {
		owner, err := f.VerificationTOTP()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.TOTPVerifyService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_verification_totp"}
		}
		p := h.verification
		config.VerificationTOTPVerify = &mfahttp.TOTPVerifyConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout}
	}
	if h != nil && h.recovery != nil {
		owner, err := f.PasswordRecovery()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.RecoveryUseService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_mfa_recovery"}
		}
		p := h.recovery
		selection := mfahttp.RecoveryUseConfig{PasswordPrimary: true, Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout}
		config.RecoveryUse = &selection
	}
	if h != nil && h.oauthRecovery != nil {
		owner, err := f.OAuthRecovery()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.RecoveryUseService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_oauth_recovery"}
		}
		p := h.oauthRecovery
		config.OAuthRecoveryUse = &mfahttp.RecoveryUseConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout}
	}
	if h != nil && h.otp != nil {
		owner, err := f.PasswordOTP()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.OTPVerifyService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_mfa_otp"}
		}
		p := h.otp
		selection := mfahttp.OTPVerifyConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout, LogoutCSRFCookie: logoutCSRF}
		config.OTPVerify = &selection
	}
	if h != nil && h.send != nil {
		owner, err := f.PasswordOTP()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.OTPSendService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_mfa_otp_send"}
		}
		p := h.send
		selection := mfahttp.OTPSendConfig{Network: network, Service: native, Rate: h.delivery, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Now: time.Now, MaximumDuration: p.timeout}
		config.OTPSend = &selection
	}
	if h != nil && h.securityKey != nil {
		owner, err := f.MFASecurityKeyAssertion()
		if err != nil {
			return nil, err
		}
		p := h.securityKey
		config.SecurityKeyAssertOptions = &mfahttp.SecurityKeyAssertOptionsConfig{Network: network, Service: owner, Rate: h.delivery, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Now: time.Now, MaximumDuration: p.timeout}
	}
	if h != nil && h.keyVerify != nil {
		owner, err := f.MFASecurityKeyCompletion()
		if err != nil {
			return nil, err
		}
		native, ok := owner.(mfahttp.SecurityKeyVerifyService)
		if !ok {
			return nil, identity.InvalidInputError{Field: "reference_http_mfa_security_key_verify"}
		}
		p := h.keyVerify
		config.SecurityKeyAssertVerify = &mfahttp.SecurityKeyAssertVerifyConfig{Network: network, Service: native, Rate: h.rate, Origin: identityhttp.Origin(p.origin), CallbackURL: p.callback, SessionCookie: p.cookie, Device: *s.state.features.httpPreAuth.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: p.audience, Now: time.Now, MaximumDuration: p.timeout, LogoutCSRFCookie: logoutCSRF}
	}
	feature, err := mfahttp.NewFeature(config)
	if err != nil {
		return nil, err
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		return nil, err
	}
	for i := range operations {
		if operations[i].Record.OperationID == "identity.mfa.factor-update" || operations[i].Record.OperationID == "identity.mfa.disable" || operations[i].Record.OperationID == "identity.admin.mfa-recovery-issue" {
			operations[i].Handler = s.guardSessionLifetime(operations[i].Handler)
		}
		if operations[i].Record.OperationID == "identity.mfa.list" {
			operations[i].Handler = s.guardSessionLifetime(operations[i].Handler)
		}
		if operations[i].Record.OperationID == "identity.mfa.enable" || operations[i].Record.OperationID == "identity.mfa.security-key-register-options" || operations[i].Record.OperationID == "identity.mfa.security-key-register-verify" || operations[i].Record.OperationID == "identity.mfa.totp-uri" || operations[i].Record.OperationID == "identity.mfa.recovery-regenerate" || operations[i].Record.OperationID == "identity.mfa.trusted-device-revoke" || (operations[i].Record.OperationID == "identity.mfa.totp-verify" && (config.EnrollmentConfirmation != nil || config.ActiveStepUp != nil)) {
			operations[i].Handler = &mfaEnrollmentLifetimeHandler{state: s.state, next: operations[i].Handler, operation: operations[i].Record.OperationID, stepup: config.ActiveStepUp != nil, stepupOnly: config.ActiveStepUp != nil && config.EnrollmentConfirmation == nil && config.TOTPVerify == nil && config.PasswordTOTPVerify == nil && config.VerificationTOTPVerify == nil && config.UsernameTOTPVerify == nil && config.PasskeyTOTPVerify == nil}
		}
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/mfa", Operations: operations})
	return &feature, err
}

// Format redacts deployment and rate key configuration.
func (HTTPMFAConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPMFAConfiguration(redacted)"))
}

// MarshalJSON denies implicit key export.
func (HTTPMFAConfiguration) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit export and map-key disclosure.
func (HTTPMFAConfiguration) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// LogValue emits only a fixed redacted marker.
func (HTTPMFAConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.HTTPMFAConfiguration(redacted)")
}

// phoneOTPTOTPHTTPProfile binds the phone SMS-code completion route to the OTP
// signin deployment. The route binds the original flow's callback, so the OTP
// pre-auth deployment must name one, and completion reads the SMS-code
// signin's history, which is scoped to the HTTP phone signin actor.
func phoneOTPTOTPHTTPProfile(c StoreConfiguration, base *preAuthHTTPState, h HTTPMFAConfiguration) (*passwordTOTPHTTPProfile, error) {
	invalid := identity.InvalidInputError{Field: "reference_http_mfa"}
	if base == nil || c.PhoneOTPSignin == nil || c.PhoneOTPSignin.TOTP == nil || c.OTP == nil || c.OTP.Signin == nil || c.OTP.PreAuth == nil || c.HTTPPhoneOTPSignin == nil {
		return nil, invalid
	}
	n, p := c.OTP.Signin, *c.OTP.PreAuth
	// One HTTPMFA actor serves every selected completion route, so combined
	// selections must share it with the phone signin actor.
	if c.HTTPPhoneOTPSignin.ActorID != h.ActorID {
		return nil, identity.InvalidInputError{Field: "reference_http_mfa_phone_otp_actor"}
	}
	if p.CallbackURL == "" || p.Origin != base.deployment.Origin || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
		return nil, invalid
	}
	return &passwordTOTPHTTPProfile{origin: p.Origin, callback: p.CallbackURL, audience: n.Profile.Audience, cookie: n.Issuer.Cookie, timeout: c.PhoneOTPSignin.TOTP.Completion.MaximumDuration}, nil
}

// oauthTOTPHTTPProfile binds OAuth-primary TOTP completion to the social
// signin deployment: its origin, callback, session cookie and policy.
func oauthTOTPHTTPProfile(c StoreConfiguration, base *preAuthHTTPState, h HTTPMFAConfiguration) (*passwordTOTPHTTPProfile, error) {
	invalid := identity.InvalidInputError{Field: "reference_http_mfa_oauth"}
	if base == nil || c.SocialOAuth == nil || c.SocialOAuth.Signin == nil || c.SocialOAuth.Signin.MFA == nil || c.Session == nil || c.HTTPSocialOAuth == nil {
		return nil, invalid
	}
	n, p := c.SocialOAuth, c.SocialOAuth.Signin
	if n.Origin != base.deployment.Origin || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
		return nil, invalid
	}
	return &passwordTOTPHTTPProfile{origin: n.Origin, callback: p.CallbackURL, audience: p.Completion.Audience, cookie: p.Completion.Issuer.Cookie, timeout: p.MFA.Completion.MaximumDuration}, nil
}

// passwordTOTPHTTPProfileFor binds the password-primary completion route to
// the password signin deployment and its pre-auth actor.
func passwordTOTPHTTPProfileFor(c StoreConfiguration, base *preAuthHTTPState, h HTTPMFAConfiguration) (*passwordTOTPHTTPProfile, error) {
	invalid := identity.InvalidInputError{Field: "reference_http_mfa"}
	if base == nil || c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.PasswordSignin.MFA == nil || c.PasswordSignin.TOTP == nil {
		return nil, invalid
	}
	n, p := c.PasswordSignin.Native, *c.PasswordSignin.PreAuth
	if p.Origin != base.deployment.Origin || p.ActorID != h.ActorID || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(h.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(h.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion {
		return nil, invalid
	}
	return &passwordTOTPHTTPProfile{origin: p.Origin, callback: p.CallbackURL, audience: n.Profile.Audience, cookie: n.Issuance.Cookie, timeout: c.PasswordSignin.TOTP.MaximumDuration, trustedDevice: c.PasswordSignin.TrustedDevice != nil}, nil
}

// requireOAuthMFAArms refuses a graph whose signin-token advertises an OAuth
// MFA method without the HTTP arm that completes it: every advertised method
// must have its X-MFA-Variant: oauth route, and no OAuth arm may be selected
// for a method the challenge never offers. A user is never told a method
// works that no route completes.
func requireOAuthMFAArms(c StoreConfiguration) error {
	// Signin-token and popup complete deliver the OAuth MFA challenge in
	// their response; the redirect and form-post callbacks hand it off to the
	// same arms through the handoff cookie.
	if c.SocialOAuth == nil || c.SocialOAuth.Signin == nil || c.SocialOAuth.Signin.MFA == nil || c.HTTPSocialOAuth == nil {
		return nil
	}
	h := c.HTTPSocialOAuth
	if !h.SigninToken && !h.Popup && !h.Callback && !h.FormPost {
		// MFA selected with no mode that can deliver it refuses every enrolled
		// user: dead configuration, refused at composition.
		return identity.InvalidInputError{Field: "reference_http_mfa_oauth_arms"}
	}
	arms := HTTPMFAConfiguration{}
	if c.HTTPMFA != nil {
		arms = *c.HTTPMFA
	}
	methods := c.SocialOAuth.Signin.MFA.Challenge.AllowedMethods
	if slices.Contains(methods, "totp") != arms.OAuthTOTPVerify || slices.Contains(methods, "recovery-code") != arms.OAuthRecoveryUse {
		return identity.InvalidInputError{Field: "reference_http_mfa_oauth_arms"}
	}
	return nil
}
