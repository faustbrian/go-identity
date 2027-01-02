package reference

import (
	"fmt"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// SocialOAuthSigninConfiguration selects native existing-account signin with
// original preauth and session completion, independently of HTTP selection.
// FlowKeyIndex selects PasswordSignin.Native.FlowKeys; no second key set, store
// or workflow is supplied. ActorID is the fixed login service, not a user.
// Origin/policy/provider/transaction custody come from SocialOAuth. Completion
// must match the common session namespace, audience, lookup and CSRF custody.
// The graph supplies its existing counted/audited risk evaluator and keys.
// CSRFCookie is needed only by the selected same-origin HTTP callback profile.
// Callers must not mutate borrowed configuration during construction.
type SocialOAuthSigninConfiguration struct {
	// Signup explicitly replaces existing-account signin with generic OIDC
	// first-account creation. Nil preserves existing-account-only behavior.
	Signup              *SocialOAuthSignupConfiguration
	ActorID             identity.ActorID
	CallbackURL         string
	FlowKeyIndex        uint32
	FlowTTL             time.Duration
	TokenSize           int
	FlowCookie          session.CookiePolicy
	RiskConfigurationID string
	Completion          oauthpg.SigninCompletionConfig
	CSRFCookie          session.CSRFCookiePolicy
	// MFA continues an existing account whose user has enrolled factors into
	// the OAuth MFA challenge and its TOTP completion instead of refusing
	// the signin. Nil keeps the refusal. It cannot be combined with Signup.
	MFA *SocialOAuthMFAConfiguration
}

// SocialOAuthMFAConfiguration selects the OAuth MFA challenge and its native
// TOTP completion. Challenge owns its issuer and preparation keys, lifetime
// and attempts, with AllowedMethods exactly ["totp"] (or ["totp",
// "recovery-code"] with Recovery); its issuer audience is
// the completion audience. Completion keeps the bounded counter, comparison
// and encryption semantics of native TOTP completion. Inputs are borrowed and
// immutable; construction performs no IO.
type SocialOAuthMFAConfiguration struct {
	Challenge  oauthpg.SigninMFAConfig
	Completion MagicLinkTOTPConfiguration
	// Recovery selects recovery-code completion of the same continuation,
	// and then requires AllowedMethods exactly ["totp", "recovery-code"]. Nil
	// keeps TOTP the only completion.
	Recovery *PasswordRecoveryConfiguration
}

// composedMethods are the only AllowedMethods the composed completions
// cover: "recovery-code" only when Recovery composes its completion.
func (c SocialOAuthMFAConfiguration) composedMethods() []string {
	if c.Recovery != nil {
		return []string{"totp", "recovery-code"}
	}
	return []string{"totp"}
}

// Format redacts signing, comparison and encryption custody.
func (SocialOAuthMFAConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SocialOAuthMFAConfiguration(redacted)"))
}

// MarshalJSON rejects implicit startup-key export.
func (SocialOAuthMFAConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit textual startup-key export.
func (SocialOAuthMFAConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type socialSigninState struct {
	signup        *oauthpg.SignupService
	start         *oauthpg.SigninService
	complete      *oauthpg.SigninCompletionService
	preauth       *session.PreAuthIssuer
	actor         identity.ActorID
	callback      string
	flowCookie    session.CookiePolicy
	csrfCookie    session.CSRFCookiePolicy
	audience      string
	sessionSchema string
	// totp completes the OAuth MFA continuation; nil without MFA.
	totp *magicLinkTOTPService
	// recovery completes it with a recovery code; nil unless selected.
	recovery *magicLinkTOTPService
}

func composeSocialSignin(c StoreConfiguration, d ReferenceDependencies, evaluation risk.Evaluator) (*socialSigninState, error) {
	if c.SocialOAuth == nil || c.SocialOAuth.Signin == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_social_signin"}
	if c.OTP == nil || c.PasswordSignin == nil || c.PasswordSignup == nil || c.Session == nil || d.PostgreSQL == nil {
		return nil, invalid
	}
	n, p := c.SocialOAuth, *c.SocialOAuth.Signin
	if p.Signup != nil && c.OAuthProxyPreview != nil {
		return nil, invalid
	}
	sessions, password := c.Session.Native.Execution, c.PasswordSignin.Native
	if uint64(p.FlowKeyIndex) >= uint64(len(password.FlowKeys)) || !slices.Contains(n.CallbackAllowlist, p.CallbackURL) || password.Session != sessions.Repository {
		return nil, invalid
	}
	completion := p.Completion
	if completion.LastLoginMethod != nil {
		return nil, invalid
	}
	if len(socialOAuthLastLoginMethods(c)) != 0 {
		lastLogin := *c.Session.LastLoginMethod
		completion.LastLoginMethod = &lastLogin
	}
	if completion.PolicyNamespace != sessions.Profile.PolicyNamespace || completion.Audience != sessions.Profile.Audience || !sessionIssuanceMatches(*c.Session, completion.Issuer, completion.CSRF) {
		return nil, invalid
	}
	startConfig := oauthpg.SigninServiceConfig{
		Schema: n.Schema, ConfigurationID: n.ConfigurationID, PolicyID: n.PolicyID, Origin: n.Origin,
		GlobalAuthorityID: sessions.Profile.GlobalAuthorityID, Providers: n.Providers, CallbackAllowlist: n.CallbackAllowlist,
		Session: sessions.Repository, FlowKeys: password.FlowKeys,
		Risk:        risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluation, ConfigurationID: p.RiskConfigurationID, Keys: c.OTP.RiskKeys},
		Coordinator: n.Coordinator, Capability: n.Issuer, CapabilityPreparation: c.PasswordSignup.Preparation,
		MaximumDuration: n.MaximumDuration, StateLifetime: n.StateLifetime, AuditRetentionPolicyVersion: sessions.AuditRetentionVersion,
		IntentKey: n.IntentKey, CurrentStateKeyVersion: n.CurrentStateKeyVersion, StateKeys: n.StateKeys,
		CurrentPKCEKeyVersion: n.CurrentPKCEKeyVersion, PKCECommitmentKeys: n.PKCECommitmentKeys,
		CurrentEnvelopeKey: n.CurrentEnvelopeKey, EnvelopeKeys: n.EnvelopeKeys,
	}
	start, err := oauthpg.NewSigninService(d.PostgreSQL, startConfig)
	if err != nil {
		return nil, err
	}
	complete, err := oauthpg.NewSigninCompletionService(start, completion)
	if err != nil {
		return nil, err
	}
	var totp, recovery *magicLinkTOTPService
	if p.MFA != nil {
		if p.Signup != nil || !slices.Equal(p.MFA.Challenge.AllowedMethods, p.MFA.composedMethods()) {
			return nil, invalid
		}
		// The redirect and form-post callbacks hand the challenge off through
		// the oauth http/mfa arms whenever they are composed.
		challenge := p.MFA.Challenge
		challenge.CallbackHandoff = c.HTTPSocialOAuth != nil && (c.HTTPSocialOAuth.Callback || c.HTTPSocialOAuth.FormPost)
		complete, err = complete.WithMFA(challenge)
		if err != nil {
			return nil, err
		}
		totp, err = composeSocialTOTP(c, d, complete, password.FlowKeys[p.FlowKeyIndex], completion, n.Coordinator.AdmissionPolicy.PolicyVersion, evaluation)
		if err != nil {
			return nil, err
		}
		if p.MFA.Recovery != nil {
			recovery, err = composeSocialRecovery(c, d, complete, password.FlowKeys[p.FlowKeyIndex], completion, n.Coordinator.AdmissionPolicy.PolicyVersion, evaluation)
			if err != nil {
				return nil, err
			}
		}
	}
	var signup *oauthpg.SignupService
	if p.Signup != nil {
		signup, err = composeSocialSignup(c, d, startConfig, completion)
		if err != nil {
			return nil, err
		}
	}
	const action = "identity.oauth.callback"
	version := n.Coordinator.AdmissionPolicy.PolicyVersion
	executor, err := sessionpg.NewPreAuthIssueExecutor(d.PostgreSQL, sessionpg.PreAuthIssueExecutorConfig{Repository: sessions.Repository, Coordinator: n.Coordinator, Authorization: n.Coordinator.AdmissionPolicy.Authorization, Clock: sessions.Clock, ActorID: p.ActorID, Action: action, Origin: n.Origin, CallbackURL: p.CallbackURL, PolicyID: n.PolicyID, PolicyVersion: version, AuditRetentionVersion: sessions.AuditRetentionVersion})
	if err != nil {
		return nil, err
	}
	preauth, err := session.NewPreAuthIssuer(executor, session.PreAuthIssuerConfig{ActorID: p.ActorID, Action: action, Origin: n.Origin, CallbackURL: p.CallbackURL, PolicyID: n.PolicyID, PolicyVersion: version, Clock: sessions.Clock, MaximumDuration: sessions.Repository.MaximumDuration, FlowTTL: p.FlowTTL, LookupKey: password.FlowKeys[p.FlowKeyIndex], TokenSize: p.TokenSize, Cookie: p.FlowCookie})
	if err != nil {
		return nil, err
	}
	if c.HTTPSocialOAuth != nil && (c.HTTPSocialOAuth.SigninStart || c.HTTPSocialOAuth.Callback) {
		if c.HTTPPreAuth == nil || c.HTTPPreAuth.Device == nil || n.Origin != c.OTP.PreAuth.Origin || p.FlowTTL != 5*time.Minute {
			return nil, invalid
		}
		flow, e := p.FlowCookie.DeletionAttributes()
		base, b := c.OTP.PreAuth.Cookie.DeletionAttributes()
		if e != nil || b != nil || flow.String() != base.String() {
			return nil, invalid
		}
		if _, err := p.CSRFCookie.DeletionAttributes(); err != nil {
			return nil, invalid
		}
	}
	return &socialSigninState{start: start, complete: complete, signup: signup, preauth: preauth, actor: p.ActorID, callback: p.CallbackURL, flowCookie: p.FlowCookie, csrfCookie: p.CSRFCookie, audience: completion.Audience, sessionSchema: sessions.Repository.Schema, totp: totp, recovery: recovery}, nil
}

// Format redacts native configuration and borrowed secret custody.
func (SocialOAuthSigninConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SocialOAuthSigninConfiguration(redacted)"))
}

// MarshalJSON rejects implicit runtime configuration export.
func (SocialOAuthSigninConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit runtime configuration export.
func (SocialOAuthSigninConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// composeSocialTOTP selects TOTP completion of the OAuth MFA continuation.
// Its continuations record the OAuth signin command policy; the completion
// owner admits only the browser the signin's challenge consumed.
func composeSocialTOTP(c StoreConfiguration, d ReferenceDependencies, primary *oauthpg.SigninCompletionService, lookup session.DigestKey, completion oauthpg.SigninCompletionConfig, policyVersion uint64, evaluator risk.Evaluator) (*magicLinkTOTPService, error) {
	invalid := identity.InvalidInputError{Field: "reference_social_totp"}
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || primary == nil || c.Session == nil {
		return nil, invalid
	}
	n, m, e := c.SocialOAuth.Signin.MFA.Completion, c.SocialOAuth.Signin.MFA, c.Session.Native.Execution
	if n.MaximumDuration <= 0 || n.MaximumDuration > c.SocialOAuth.MaximumDuration || n.Counters.Schema != c.Velocity.Schema || n.Counters.CommandCounters == nil || n.Counters.CommandCounters.Policy != c.Velocity.Native.Policy || m.Challenge.Issuer.Audience != completion.Audience {
		return nil, invalid
	}
	admitted, err := n.Counters.CommandCounters.Policy.Admit("identity.mfa.totp-verify")
	if err != nil || admitted.PolicyVersion != n.Counters.PolicyVersion {
		return nil, invalid
	}
	// #nosec G101 -- credential kind and owner labels, not credentials.
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: e.Profile.GlobalAuthorityID, PolicyNamespace: completion.PolicyNamespace, Audience: completion.Audience, AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth"}
	issuance := completion.Issuer
	issuance.Clock = e.Clock
	config := MagicLinkTOTPCompletionConfig{MaximumDuration: n.MaximumDuration, ConfigurationID: n.ConfigurationID, PolicyID: n.PolicyID, Coordinator: e.Coordinator, Issuer: m.Challenge.Issuer, Session: e.Repository, Profile: sessionpg.MagicLinkAdmissionConfig{GlobalAuthorityID: profile.GlobalAuthorityID, PolicyNamespace: profile.PolicyNamespace, Audience: profile.Audience}, SessionIssuer: issuance, CSRF: completion.CSRF, CookieKeys: map[uint32]session.DigestKey{}, Risk: risk.ProtectedProviderAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: n.ConfigurationID, Keys: n.RiskKeys}, Counters: n.Counters, ComparisonKey: n.ComparisonKey, ComparisonKeyVersion: n.ComparisonKeyVersion, ActiveEnvelopeKeyID: n.ActiveEnvelopeKeyID}
	probe, err := session.ParseToken(strings.Repeat("A", 43))
	if err != nil {
		return nil, invalid
	}
	digest, err := probe.Digest(lookup, "mfa-configuration")
	if err != nil || digest.KeyVersion == 0 {
		return nil, invalid
	}
	config.CookieKeys[digest.KeyVersion] = lookup
	return newOAuthTOTPService(d.PostgreSQL, primary, config, profile, policyVersion, keys)
}

// composeSocialRecovery selects recovery-code completion of the OAuth MFA
// continuation, with the same issuer, session admission and browser keys as
// its TOTP completion and its own counted risk and recovery-set keys.
func composeSocialRecovery(c StoreConfiguration, d ReferenceDependencies, primary *oauthpg.SigninCompletionService, lookup session.DigestKey, completion oauthpg.SigninCompletionConfig, policyVersion uint64, evaluator risk.Evaluator) (*magicLinkTOTPService, error) {
	invalid := identity.InvalidInputError{Field: "reference_social_recovery"}
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || primary == nil || c.Session == nil || c.SocialOAuth.Signin.MFA.Recovery == nil {
		return nil, invalid
	}
	n, m, e := *c.SocialOAuth.Signin.MFA.Recovery, c.SocialOAuth.Signin.MFA, c.Session.Native.Execution
	if n.MaximumDuration <= 0 || n.MaximumDuration > c.SocialOAuth.MaximumDuration || n.Counters.Schema != c.Velocity.Schema || n.Counters.CommandCounters == nil || n.Counters.CommandCounters.Policy != c.Velocity.Native.Policy || m.Challenge.Issuer.Audience != completion.Audience || len(n.VerificationKeys) == 0 {
		return nil, invalid
	}
	admitted, err := n.Counters.CommandCounters.Policy.Admit("identity.mfa.recovery-use")
	if err != nil || admitted.PolicyVersion != n.Counters.PolicyVersion {
		return nil, invalid
	}
	// #nosec G101 -- credential kind and owner labels, not credentials.
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: e.Profile.GlobalAuthorityID, PolicyNamespace: completion.PolicyNamespace, Audience: completion.Audience, AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth"}
	issuance := completion.Issuer
	issuance.Clock = e.Clock
	config := MagicLinkTOTPCompletionConfig{MaximumDuration: n.MaximumDuration, ConfigurationID: n.ConfigurationID, PolicyID: n.PolicyID, Coordinator: e.Coordinator, Issuer: m.Challenge.Issuer, Session: e.Repository, Profile: sessionpg.MagicLinkAdmissionConfig{GlobalAuthorityID: profile.GlobalAuthorityID, PolicyNamespace: profile.PolicyNamespace, Audience: profile.Audience}, SessionIssuer: issuance, CSRF: completion.CSRF, CookieKeys: map[uint32]session.DigestKey{}, Risk: risk.ProtectedProviderAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: n.ConfigurationID, Keys: n.RiskKeys}, Counters: n.Counters, ActiveEnvelopeKeyID: n.ActiveEnvelopeKeyID}
	probe, err := session.ParseToken(strings.Repeat("A", 43))
	if err != nil {
		return nil, invalid
	}
	digest, err := probe.Digest(lookup, "mfa-configuration")
	if err != nil || digest.KeyVersion == 0 {
		return nil, invalid
	}
	config.CookieKeys[digest.KeyVersion] = lookup
	return newOAuthRecoveryService(d.PostgreSQL, primary, config, profile, policyVersion, keys, n.VerificationKeys)
}
