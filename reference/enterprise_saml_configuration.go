package reference

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

const enterpriseSAMLACSAction = "identity.sso.saml-acs"

// EnterpriseSAMLConfiguration selects one installed, managed linked-member
// provider. Reference supplies the graph's clock, envelope, storage, policy
// and SAML signer/verifier. Leave Routing.Clock/Envelope, Login.Session/
// GlobalAuthorityID/Envelope/AuditRetentionPolicyVersion, Login.Risk.Evaluation/
// Keys, Login.Profiles, Completion.Issuer.Clock, and Completion.Verify unset.
// Login.RequestKeys uses a dedicated namespace for canonical SAML starts,
// never a password, OAuth2/OIDC, or provider-management request namespace.
type EnterpriseSAMLConfiguration struct {
	Routing ssopg.ProviderRouterConfig
	Login   ssopg.ProviderLoginConfig
	// Profile.NameIDPolicy is the immutable format allowlist for both SP and
	// explicitly selected IdP login. Zero retains emailAddress and persistent.
	// Profile.OmitRelayState explicitly selects the same no-wire-relay mode in
	// native SP start/callback and the optional HTTP feature; default is unchanged.
	// Profile.RequiredAuthenticationContext optionally requires one exact signed
	// class in both selected SP and IdP callbacks; empty retains the default.
	Profile    ssopg.StaticSAMLLoginProfile
	Completion ssopg.ProviderSAMLLoginCompletionConfig
	ClockSkew  time.Duration
	// RoleSync optionally replaces provider-owned custom role grants during
	// SP-initiated linked-member sign-in. Organization.Core.DynamicRoles is
	// required; this selects neither JIT, IdP-initiated role sync nor HTTP routes.
	// Keep it selected after applying its shared provider-role migrations.
	RoleSync *ssopg.StaticSAMLRoleMapping
	// JIT selects first-login ordinary-member provisioning through the existing
	// signed SP callback. Nil retains linked-only behavior. It cannot be combined
	// with RoleSync or IDPInitiated; no unsolicited provisioning is selected.
	JIT *EnterpriseSAMLJITConfiguration
	// RetainJITHistory keeps installed shared and SAML provenance migrations
	// after disabling JIT. It does not enable provisioning; retain this selection
	// with the SAML profile after applying its forward-only histories.
	RetainJITHistory bool
	// IDPInitiated selects forward storage for unsolicited sign-in. Keep it
	// selected after applying the migrations, even when HTTP exposure is off.
	IDPInitiated *EnterpriseSAMLIDPConfiguration
	// Logout selects the installed IdP's signed logout profile and durable
	// subject custody. Keep it configured after applying its migrations.
	Logout *EnterpriseSAMLLogoutConfiguration
	// LogoutStart selects local SP-initiated logout and optional provider
	// Redirect. Keep it configured after applying its migrations.
	LogoutStart *EnterpriseSAMLLogoutStartConfiguration
}

func (EnterpriseSAMLConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.EnterpriseSAMLConfiguration(redacted)")
}
func (EnterpriseSAMLConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (EnterpriseSAMLConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// HTTPEnterpriseSAMLConfiguration opts into the exact login and POST ACS
// pair, without selecting a normal pre-auth or device endpoint. The flow key
// is a retained native lookup key; FlowSignalKey is dedicated transport risk
// correlation. Both application returns must be on Login.CallbackAllowlist.
type HTTPEnterpriseSAMLConfiguration struct {
	FlowKeyIndex                   uint32
	FlowSignalKey                  session.DigestKey
	IdentityProviderOrigin         identityhttp.Origin
	AuthorizationEndpoint          string
	SuccessCallback, ErrorCallback string
	CSRFCookie                     session.CSRFCookiePolicy
	Lifetime                       session.LifetimeConfig
	// Metadata opts into an anonymous read of the installed public SP metadata.
	Metadata bool
	// IDPInitiated opts into the linked-user unsolicited POST route. It requires
	// the corresponding native configuration and applied migrations.
	IDPInitiated bool
	// Logout opts into cookie-free Single Logout POST. If native Redirect is
	// configured, it also settles replies to outstanding SP requests.
	Logout bool
	// LogoutStart opts into the original-cookie SP start. A configured
	// Redirect requires Logout so the provider can return to this SP.
	LogoutStart bool
}

// EnterpriseSAMLIDPConfiguration selects a signed assertion age limit and a
// dedicated versioned keyring for confirmation commitments. Retain versions
// needed by in-flight confirmations until their original deadlines expire.
type EnterpriseSAMLIDPConfiguration struct {
	MaximumAge             time.Duration
	CurrentConfirmationKey uint32
	ConfirmationKeys       map[uint32][32]byte
}

func (EnterpriseSAMLIDPConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.EnterpriseSAMLIDPConfiguration(redacted)")
}
func (EnterpriseSAMLIDPConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (EnterpriseSAMLIDPConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type enterpriseSAMLState struct {
	start            *ssopg.ProviderLoginService
	completion       *ssopg.ProviderSAMLLoginCompletionService
	metadata         *ssopg.ProviderSAMLMetadataService
	idp              *enterpriseSAMLIDPState
	idpStorage       bool
	roleSync         bool
	jitHistory       bool
	logout           *enterpriseSAMLLogoutState
	logoutStart      *enterpriseSAMLLogoutStartState
	profile          ssopg.StaticSAMLLoginProfile
	preauth          *session.PreAuthIssuer
	http             *HTTPEnterpriseSAMLConfiguration
	tenant           identity.TenantID
	origin, audience string
	sessionSchema    string
	callbacks        []string
	duration         time.Duration
}

func validateEnterpriseSAMLSelection(c StoreConfiguration) error {
	invalid := identity.InvalidInputError{Field: "reference_enterprise_saml"}
	n, h := c.EnterpriseSAML, c.HTTPEnterpriseSAML
	if n == nil {
		if h != nil {
			return invalid
		}
		return nil
	}
	if c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil || c.Session == nil || c.Organization == nil || c.OTP == nil || len(c.Session.CSRFKeys) == 0 ||
		n.ClockSkew < 0 || n.ClockSkew > 5*time.Minute {
		return invalid
	}
	if n.RoleSync != nil && c.Organization.Core.DynamicRoles.Version == 0 {
		return invalid
	}
	if n.JIT != nil {
		membership := c.Organization.Core
		if n.JIT.PolicyVersion == 0 || membership.PolicyVersion == 0 || membership.MaximumMembers == 0 || membership.MaximumPerUser == 0 ||
			n.RoleSync != nil || n.IDPInitiated != nil {
			return invalid
		}
	}
	if err := validateEnterpriseSAMLLogoutStartSelection(n, h); err != nil {
		return err
	}
	startNamespace := n.Login.RequestKeys.Namespace
	if startNamespace == "" || startNamespace == c.OTP.RequestKeys.Namespace ||
		c.PasswordSignup != nil && startNamespace == c.PasswordSignup.Native.RequestKeys.Namespace ||
		c.EnterpriseOIDC != nil && startNamespace == c.EnterpriseOIDC.Login.RequestKeys.Namespace ||
		c.EnterpriseOAuth2 != nil && startNamespace == c.EnterpriseOAuth2.Login.RequestKeys.Namespace {
		return invalid
	}
	if h == nil {
		return nil
	}
	if c.HTTPRate == nil || c.HTTPSession == nil || c.HTTPSession.Transport != session.CredentialCookie ||
		!slices.Contains(c.HTTPSession.TrustedOrigins, identityhttp.Origin(n.Login.Origin)) ||
		uint64(h.FlowKeyIndex) >= uint64(len(n.Login.FlowKeys)) || h.FlowSignalKey == (session.DigestKey{}) ||
		!slices.Contains(n.Login.CallbackAllowlist, h.SuccessCallback) || !slices.Contains(n.Login.CallbackAllowlist, h.ErrorCallback) ||
		h.IDPInitiated && n.IDPInitiated == nil || h.Logout && n.Logout == nil {
		return invalid
	}
	csrf, err := h.CSRFCookie.DeletionAttributes()
	if err != nil || csrf.SameSite != http.SameSiteLaxMode {
		return invalid
	}
	matchesCSRF := func(other session.CSRFCookiePolicy) bool {
		attributes, err := other.DeletionAttributes()
		return err == nil && attributes.String() == csrf.String()
	}
	if c.HTTPEnterpriseOIDC != nil && !matchesCSRF(c.HTTPEnterpriseOIDC.CSRFCookie) ||
		c.HTTPEnterpriseOAuth2 != nil && !matchesCSRF(c.HTTPEnterpriseOAuth2.CSRFCookie) ||
		c.SocialOAuth != nil && c.SocialOAuth.Signin != nil && c.HTTPSocialOAuth != nil && c.HTTPSocialOAuth.Callback && !matchesCSRF(c.SocialOAuth.Signin.CSRFCookie) {
		return invalid
	}
	return nil
}

func composeEnterpriseSAML(c StoreConfiguration, d ReferenceDependencies, evaluator risk.Evaluator, crypto *envelope.Service) (*enterpriseSAMLState, error) {
	if c.EnterpriseSAML == nil {
		return nil, nil
	}
	n := *c.EnterpriseSAML
	selected := c.Session.Native.Execution
	invalid := identity.InvalidInputError{Field: "reference_enterprise_saml"}
	lastLogin, ok := enterpriseSSOLastLogin(c, n.Completion.LastLoginMethod)
	if !ok {
		return nil, invalid
	}
	n.Completion.LastLoginMethod = lastLogin
	if n.Routing.Clock != nil || n.Routing.Envelope != nil || n.Login.Session != (sessionpg.Config{}) || n.Login.GlobalAuthorityID != "" ||
		n.Login.Envelope != nil || n.Login.AuditRetentionPolicyVersion != 0 || n.Login.Risk.Evaluation != (risk.Evaluator{}) || len(n.Login.Risk.Keys) != 0 ||
		len(n.Login.Profiles) != 0 || n.Completion.Issuer.Clock != nil || n.Completion.Verify != nil {
		return nil, invalid
	}
	if n.Completion.PolicyNamespace != selected.Profile.PolicyNamespace || n.Completion.Audience != selected.Profile.Audience ||
		!sessionIssuanceMatches(*c.Session, n.Completion.Issuer, n.Completion.CSRFKey) || n.Login.Coordinator.MaximumDuration > c.OTP.Timeout {
		return nil, invalid
	}
	for _, policy := range []*kernel.CommandQueryPolicy{n.Login.Coordinator.AdmissionPolicy, n.Login.Coordinator.QueryPolicy, &n.Login.RequestKeys.Policy} {
		if policy == nil || policy.PolicyVersion != selected.PolicyVersion || !sameServerAuthorization(policy.Authorization, selected.Authorization) {
			return nil, invalid
		}
	}
	if n.LogoutStart != nil {
		policy := n.LogoutStart.RequestKeys.Policy
		if policy.PolicyVersion != selected.PolicyVersion || !sameServerAuthorization(policy.Authorization, selected.Authorization) {
			return nil, invalid
		}
		if keys := n.LogoutStart.RelayStateRequestKeys; keys != nil {
			policy := keys.Policy
			if policy.PolicyVersion != selected.PolicyVersion || !sameServerAuthorization(policy.Authorization, selected.Authorization) {
				return nil, invalid
			}
		}
	}
	if n.Logout != nil && n.Logout.RequestKeys != nil {
		policy := n.Logout.RequestKeys.Policy
		if policy.PolicyVersion != selected.PolicyVersion || !sameServerAuthorization(policy.Authorization, selected.Authorization) {
			return nil, invalid
		}
	}
	n.Routing.Clock, n.Routing.Envelope = selected.Clock, crypto
	n.Login.Session, n.Login.GlobalAuthorityID = selected.Repository, selected.Profile.GlobalAuthorityID
	n.Login.Envelope, n.Login.AuditRetentionPolicyVersion = crypto, selected.AuditRetentionVersion
	n.Login.Risk.Evaluation, n.Login.Risk.Keys = evaluator, c.OTP.RiskKeys
	router, err := ssopg.NewProviderRouter(d.PostgreSQL, n.Routing)
	if err != nil {
		return nil, err
	}
	router, err = router.WithProtocolRegistry()
	if err != nil {
		return nil, err
	}
	router, err = router.WithSAMLRouteValidation(saml.ValidateSPSigningCredential)
	if err != nil {
		return nil, err
	}
	start, err := ssopg.NewProviderLoginServiceWithSAML(router, n.Login, []ssopg.StaticSAMLLoginProfile{n.Profile}, enterpriseSAMLSignRedirect)
	if err != nil {
		return nil, err
	}
	custody, err := newEnterpriseSAMLLogoutCustody(n, n.Login.KeyReference)
	if err != nil {
		return nil, err
	}
	complete, err := composeEnterpriseSAMLCompletion(start, n, custody)
	if err != nil {
		return nil, err
	}
	complete, err = composeEnterpriseSAMLJIT(n.JIT, complete, c.Organization.Core, n.Profile, n.ClockSkew)
	if err != nil {
		return nil, err
	}
	state := &enterpriseSAMLState{start: start, completion: complete, profile: n.Profile, tenant: n.Login.TenantID, idpStorage: n.IDPInitiated != nil, roleSync: n.RoleSync != nil,
		jitHistory: n.JIT != nil || n.RetainJITHistory,
		origin:     n.Login.Origin, audience: n.Completion.Audience, sessionSchema: selected.Repository.Schema,
		callbacks: slices.Clone(n.Login.CallbackAllowlist), duration: n.Login.Coordinator.MaximumDuration}
	if custody != nil {
		state.logout, err = composeEnterpriseSAMLLogout(start, n, custody)
		if err != nil {
			return nil, err
		}
	}
	state.logoutStart, err = composeEnterpriseSAMLLogoutStart(c, d, n, start, custody)
	if err != nil {
		return nil, err
	}
	if c.HTTPEnterpriseSAML == nil {
		return state, nil
	}
	h := *c.HTTPEnterpriseSAML
	selectedKey := n.Login.FlowKeys[h.FlowKeyIndex]
	if slices.Contains(n.Login.FlowKeys, h.FlowSignalKey) || h.FlowSignalKey == n.Completion.Issuer.LookupKey {
		return nil, invalid
	}
	issuer := session.PreAuthIssuerConfig{ActorID: n.Login.ActorID, Action: enterpriseSAMLACSAction, Origin: state.origin,
		CallbackURL: state.origin + "/saml2/" + string(state.profile.ProviderID) + "/acs", PolicyID: n.Login.PolicyID, PolicyVersion: selected.PolicyVersion,
		Clock: selected.Clock, MaximumDuration: selected.Repository.MaximumDuration, FlowTTL: 5 * time.Minute,
		LookupKey: selectedKey, TokenSize: 32, Purpose: session.PreAuthSessionIssuance}
	executor, err := sessionpg.NewPreAuthIssueExecutor(d.PostgreSQL, sessionpg.PreAuthIssueExecutorConfig{Repository: selected.Repository,
		Coordinator: n.Login.Coordinator, Authorization: selected.Authorization, Clock: selected.Clock, ActorID: issuer.ActorID,
		Action: issuer.Action, Origin: issuer.Origin, CallbackURL: issuer.CallbackURL, PolicyID: issuer.PolicyID, PolicyVersion: issuer.PolicyVersion,
		AuditRetentionVersion: selected.AuditRetentionVersion, Purpose: issuer.Purpose})
	if err != nil {
		return nil, err
	}
	state.preauth, err = session.NewSAMLFrontchannelIssuer(executor, issuer)
	if err != nil {
		return nil, err
	}
	if h.Metadata {
		state.metadata, err = ssopg.NewProviderSAMLMetadataService(start, saml.SPSigningCertificate)
		if err != nil {
			return nil, err
		}
	}
	if h.IDPInitiated {
		state.idp, err = composeEnterpriseSAMLIDP(router, n, h, custody)
		if err != nil {
			return nil, err
		}
	}
	state.http = &h
	return state, nil
}
