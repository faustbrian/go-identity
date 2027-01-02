package reference

import (
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// SocialOAuthConfiguration selects native explicit-self provider account linking.
// The existing verified password/session graph supplies current user, factor,
// session and issuance-preparation authority, never an application-authored
// workflow. Schema is a dedicated RP namespace. ConfigurationID and IntentKey
// are stable across state/PKCE/envelope key rotation; changing them requires
// retaining the original deployment for in-flight requests. Providers and all
// borrowed callbacks remain bounded, concurrency-safe and caller-owned.
// HTTP is independently opt-in. Signin adds only its actual native existing-
// account owners; implicit signup is not selected here.
type SocialOAuthConfiguration struct {
	Schema, ConfigurationID, Origin, PolicyID string
	Providers                                 []oauth.Provider
	Issuer                                    capabilitypg.IssuerConfig
	Coordinator                               kernel.CoordinatorConfig
	Counters                                  riskpg.Config
	IntentKey                                 [32]byte
	MaximumDuration, StateLifetime            time.Duration
	CallbackAllowlist                         []string
	CurrentStateKeyVersion                    uint32
	StateKeys                                 map[uint32][32]byte
	CurrentPKCEKeyVersion                     uint32
	PKCECommitmentKeys                        map[uint32][32]byte
	CurrentEnvelopeKey                        string
	EnvelopeKeys                              map[string][]byte
	Signin                                    *SocialOAuthSigninConfiguration
	Unlink                                    *SocialOAuthUnlinkConfiguration
	Refresh                                   *SocialOAuthRefreshConfiguration
	// Logout selects OAuth RP-Initiated Logout for sessions the selected
	// Signin issued. It requires Signin.
	Logout *SocialOAuthLogoutConfiguration
	// AccessTokenRate explicitly enables native stored-token disclosure. The
	// borrowed policy is required for every direct invocation, including retry.
	AccessTokenRate oauthpg.ProviderAccessTokenRateAdmission
	// RetainRefreshHistory preserves installed migration histories when the
	// refresh service is disabled. It adds no Go or HTTP refresh surface.
	RetainRefreshHistory bool
	// RetainUnlinkRevocationHistory preserves installed detached custody when
	// no new deferred revocation endpoint is configured.
	RetainUnlinkRevocationHistory bool
}

// SocialOAuthRefreshConfiguration opts in to native stored refresh for named
// ordinary OAuth2 providers already configured on the same link owner.
type SocialOAuthRefreshConfiguration struct{ ProviderIDs []string }

// HTTPSocialOAuthConfiguration independently selects initiation, callback,
// refresh, provider metadata, and stored-only access-token disclosure.
// The current query-only HTTP profile binds one configured provider to its
// exact callback URL. SigninStart requires the selected native Signin profile,
// original-flow/device HTTP issuance and Callback. Callback completes explicitly
// selected native workflows; nil Signin retains linking-only behavior.
type HTTPSocialOAuthConfiguration struct {
	LinkStart, SigninStart, Callback, Refresh, ProviderInfo bool
	// AccessToken requires the native access-token selection. The HTTP
	// request consumes its own provider/IP admission without a second debit.
	AccessToken bool
	// SigninToken adds POST /v1/oauth/signin-token and the token mode of
	// signin-start for platform clients that present a provider ID token. It
	// requires SigninStart, existing-account Signin without Signup and a
	// generic OIDC provider with platform audiences.
	SigninToken bool
	// FormPost adds POST /v1/oauth/callback/form-post for the configured
	// form_post provider and installs the form_post response mode. It
	// requires SigninStart and a provider whose profile selects form_post.
	// With LinkStart and Callback it also links accounts: the form-post
	// callback seals a link transaction's provider form and the session-
	// bearing browser completes the link at GET /v1/oauth/callback.
	FormPost bool
	// Popup adds POST /v1/oauth/popup-complete, the popup mode of
	// signin-start and the popup result page at the callback. It requires
	// SigninStart and existing-account Signin without Signup.
	Popup bool
	// LinkToken adds POST /v1/account/link-token and the token mode of
	// link-start for signed-in platform clients that present a provider ID
	// token. It requires LinkStart and a generic OIDC provider with platform
	// audiences.
	LinkToken bool
	// Logout adds POST /v1/oauth/logout-start and GET
	// /v1/oauth/logout-complete. It requires the native Logout selection.
	Logout bool
}

type socialOAuthState struct {
	owner                   *oauthpg.LinkService
	schema, origin          string
	profile                 oauth.ProviderProfile
	oauth2                  *oauth.OAuth2UserInfoDetails
	callbacks               []string
	version                 authorization.Revision
	duration                time.Duration
	http                    *HTTPSocialOAuthConfiguration
	policy                  string
	signin                  *socialSigninState
	unlink                  *oauthpg.UnlinkService
	unlinkHTTP              *accountUnlinkHTTPState
	unlinkRevocation        bool
	unlinkRevocationHistory bool
	refresh                 *oauthpg.ProviderRefreshService
	refreshHistory          bool
	accessToken             *oauthpg.ProviderAccessTokenService
	logout                  *socialLogoutState
	sessionNow              func() time.Time
}

func composeSocialOAuth(c StoreConfiguration, d ReferenceDependencies, selectedSession *sessionState, evaluation risk.Evaluator) (*socialOAuthState, error) {
	invalid := identity.InvalidInputError{Field: "reference_social_oauth"}
	if c.SocialOAuth == nil {
		if c.HTTPSocialOAuth != nil {
			return nil, invalid
		}
		return nil, nil
	}
	n := *c.SocialOAuth
	if c.OTP == nil || c.PasswordSignin == nil || c.PasswordSignup == nil || c.Session == nil || selectedSession == nil || d.PostgreSQL == nil || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || !slices.Contains(c.PasswordSignin.Native.Origins, n.Origin) || n.MaximumDuration > c.OTP.Timeout || n.Counters.Schema != c.Velocity.Schema {
		return nil, invalid
	}
	for _, p := range []*kernel.CommandQueryPolicy{n.Coordinator.QueryPolicy, n.Coordinator.AdmissionPolicy} {
		if p.PolicyVersion != c.OTP.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(p.Authorization, c.OTP.RequestKeys.Policy.Authorization) {
			return nil, invalid
		}
	}
	if c.HTTPSocialOAuth != nil {
		h := *c.HTTPSocialOAuth
		if !h.LinkStart && !h.SigninStart && !h.Callback && !h.Refresh && !h.ProviderInfo && !h.AccessToken && !h.Logout || len(n.Providers) != 1 || c.HTTPRate == nil {
			return nil, invalid
		}
		// A query provider completes signin at the shared callback; a
		// form_post provider completes signin at its form_post callback, and
		// explicit links there and then at the shared callback.
		formPost := n.Providers[0].Profile().ResponseMode == "form_post"
		if h.SigninStart && (n.Signin == nil || !formPost && !h.Callback || c.HTTPPreAuth == nil || c.HTTPPreAuth.Device == nil) {
			return nil, invalid
		}
		if h.LinkToken {
			verifier, ok := n.Providers[0].(oauth.TokenCredentialVerifier)
			if !h.LinkStart || !ok || !verifier.AcceptsTokenCredentials() {
				return nil, invalid
			}
		}
		if h.SigninToken {
			verifier, ok := n.Providers[0].(oauth.TokenCredentialVerifier)
			if !h.SigninStart || n.Signin.Signup != nil || !ok || !verifier.AcceptsTokenCredentials() {
				return nil, invalid
			}
		}
		if h.FormPost != formPost || formPost && (!h.SigninStart || h.Callback != h.LinkStart || h.LinkToken || h.SigninToken || h.Popup) {
			return nil, invalid
		}
		if h.Popup && (!h.SigninStart || n.Signin.Signup != nil) {
			return nil, invalid
		}
		if h.Refresh && (n.Refresh == nil || len(n.Refresh.ProviderIDs) != 1) {
			return nil, invalid
		}
		if h.AccessToken && n.AccessTokenRate == nil {
			return nil, invalid
		}
		if h.Logout && n.Logout == nil {
			return nil, invalid
		}
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	owner, err := oauthpg.NewLinkService(d.PostgreSQL, oauthpg.LinkServiceConfig{
		Schema: n.Schema, ConfigurationID: n.ConfigurationID, PolicyID: n.PolicyID, Origin: n.Origin,
		Providers: n.Providers, CallbackAllowlist: n.CallbackAllowlist,
		Session:  sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation},
		CSRFKeys: c.Session.CSRFKeys, Coordinator: n.Coordinator, Counters: n.Counters,
		Capability: n.Issuer, CapabilityPreparation: c.PasswordSignup.Preparation,
		MaximumDuration: n.MaximumDuration, StateLifetime: n.StateLifetime,
		AuditRetentionPolicyVersion: c.Session.Native.Execution.AuditRetentionVersion,
		IntentKey:                   n.IntentKey, CurrentStateKeyVersion: n.CurrentStateKeyVersion, StateKeys: n.StateKeys,
		CurrentPKCEKeyVersion: n.CurrentPKCEKeyVersion, PKCECommitmentKeys: n.PKCECommitmentKeys,
		CurrentEnvelopeKey: n.CurrentEnvelopeKey, EnvelopeKeys: n.EnvelopeKeys,
	})
	if err != nil {
		return nil, err
	}
	signin, err := composeSocialSignin(c, d, evaluation)
	if err != nil {
		return nil, err
	}
	s := &socialOAuthState{owner: owner, schema: n.Schema, origin: n.Origin, callbacks: slices.Clone(n.CallbackAllowlist), version: authorization.Revision(n.Coordinator.AdmissionPolicy.PolicyVersion), duration: n.MaximumDuration, policy: n.PolicyID, signin: signin}
	s.refreshHistory = n.RetainRefreshHistory || n.Refresh != nil
	s.unlinkRevocationHistory = n.RetainUnlinkRevocationHistory || n.Unlink != nil && n.Unlink.ProviderRevocation != nil
	if n.Refresh != nil {
		s.refresh, err = oauthpg.NewProviderRefreshService(owner, n.Refresh.ProviderIDs)
		if err != nil {
			return nil, err
		}
	}
	if s.logout, err = composeSocialLogout(c, d); err != nil {
		return nil, err
	}
	if n.AccessTokenRate != nil {
		s.accessToken, err = oauthpg.NewProviderAccessTokenService(owner, n.AccessTokenRate)
		if err != nil {
			return nil, err
		}
	}
	if c.HTTPSocialOAuth != nil {
		h := *c.HTTPSocialOAuth
		s.http = &h
		s.sessionNow = c.Session.Native.Execution.Clock.Now
		s.profile = n.Providers[0].Profile()
		s.profile.Scopes = slices.Clone(s.profile.Scopes)
		s.profile.Algorithms = slices.Clone(s.profile.Algorithms)
		if facts, ok := n.Providers[0].(oauth.OAuth2UserInfoFacts); ok && (h.LinkStart || h.Callback || h.SigninStart) {
			profile := facts.OAuth2Profile()
			if oauth.ProviderOAuth2TokenPolicy(n.Providers[0]) != "" || profile.Validate() != nil {
				return nil, invalid
			}
			details := profile.Details
			s.oauth2 = &details
		}
	}
	return s, nil
}

func (SocialOAuthConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.SocialOAuthConfiguration(redacted)")
}
func (SocialOAuthConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (SocialOAuthConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPSocialOAuthConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HTTPSocialOAuthConfiguration(redacted)")
}
func (HTTPSocialOAuthConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPSocialOAuthConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
