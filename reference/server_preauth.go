package reference

import (
	"crypto/subtle"
	"fmt"
	"io"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// HTTPPreAuthConfiguration explicitly enables the original-flow HTTP route.
// Nil selects no route/metadata. Lifetime is the shared eventual-session policy;
// Device optionally selects non-authenticating correlation. Trusted origin,
// action, callback, cookie and policy come from the same native issuer config.
// Selected HTTP issuance requires its canonical five-minute flow lifetime;
// the direct native issuer retains its independently supported lifetime range.
// Construction copies key slices; callers must not mutate concurrently.
type HTTPPreAuthConfiguration struct {
	Lifetime session.LifetimeConfig
	Device   *session.BrowserDeviceConfig
	// AccountSetBootstrapKey opts the named password flow into pending
	// browser-container custody before any enrollment. It requires the
	// matching native account-set selection and a stable, independent key.
	// It mounts no new route and never acts as a user or member credential.
	AccountSetBootstrapKey *session.DigestKey
}

// Format redacts retained device keys and deployment policy.
func (HTTPPreAuthConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HTTPPreAuthConfiguration(redacted)")
}

// MarshalJSON rejects implicit export of retained browser-device custody.
func (HTTPPreAuthConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_serialization"}
}

// MarshalText rejects implicit export of retained browser-device custody.
func (HTTPPreAuthConfiguration) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_serialization"}
}

type preAuthHTTPState struct {
	deployment     browserFlowDeployment
	lifetime       session.LifetimeConfig
	device         *session.BrowserDeviceConfig
	action, policy string
	version        uint64
	accountSets    *preAuthAccountSetBootstrap
}

type preAuthAccountSetBootstrap struct {
	key      session.DigestKey
	audience string
}

type browserFlowDeployment struct {
	Origin, CallbackURL string
	Cookie              session.CookiePolicy
}

func composePreAuthHTTP(c StoreConfiguration) (*preAuthHTTPState, error) {
	if c.HTTPPreAuth == nil {
		return nil, nil
	}
	if c.HTTPRate == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_preauth"}
	}
	p := c.HTTPPreAuth
	if _, err := session.ResolveRememberPolicy(session.RememberDefault, p.Lifetime); err != nil {
		return nil, err
	}
	state := &preAuthHTTPState{lifetime: p.Lifetime}
	if c.OTP == nil {
		if c.Passkey == nil || c.Passkey.Standalone == nil || c.Passkey.Flow.FlowTTL != 5*time.Minute {
			return nil, identity.InvalidInputError{Field: "reference_http_preauth"}
		}
		n := c.Passkey.Flow
		state.deployment = browserFlowDeployment{Origin: n.Origin, CallbackURL: n.CallbackURL, Cookie: n.Cookie}
		state.action, state.policy, state.version = n.Action, n.PolicyID, n.PolicyVersion
	} else {
		if c.OTP.PreAuth == nil || c.OTP.PreAuth.FlowTTL != 5*time.Minute {
			return nil, identity.InvalidInputError{Field: "reference_http_preauth"}
		}
		n := c.OTP.PreAuth
		state.deployment = browserFlowDeployment{Origin: n.Origin, CallbackURL: n.CallbackURL, Cookie: n.Cookie}
		state.action, state.policy, state.version = c.OTP.PreAuthAction, c.OTP.PolicyID, c.OTP.PolicyVersion
	}
	if p.Device != nil {
		device := *p.Device
		device.Keys = slices.Clone(device.Keys)
		if _, err := session.NewBrowserDeviceCodec(device); err != nil {
			return nil, err
		}
		state.device = &device
	}
	if p.AccountSetBootstrapKey != nil {
		invalid := identity.InvalidInputError{Field: "reference_account_set_bootstrap"}
		if c.Session == nil || c.Session.AccountSets == nil || c.HTTPPasswordSignin == nil {
			return nil, invalid
		}
		accounts, key := c.Session.AccountSets, *p.AccountSetBootstrapKey
		validation := c.Session.Native.Validation
		if string(accounts.Origin) != state.deployment.Origin || !distinctAccountSetBootstrapKey(key, accounts.ContainerKeys, validation.LookupKeys) {
			return nil, invalid
		}
		if _, err := sessionhttp.NewAccountSetBrowserCookieCodec(key); err != nil {
			return nil, invalid
		}
		state.accountSets = &preAuthAccountSetBootstrap{key: key, audience: validation.Audience}
	}
	return state, nil
}

func distinctAccountSetBootstrapKey(bootstrap session.DigestKey, lookupKeySets ...[]session.DigestKey) bool {
	// DigestKey equality compares handles, not effective HMAC keys. Compare a
	// fixed startup-only probe without exporting material or retained digests.
	const scope = "reference.account-set.bootstrap.config"
	probe, err := session.ParseToken("c3RhcnR1cC1vbmx5LWFjY291bnQtc2V0LXByb2JlISE")
	if err != nil {
		return false
	}
	want, err := probe.Digest(bootstrap, scope)
	if err != nil {
		return false
	}
	for _, keys := range lookupKeySets {
		if len(keys) > 4 {
			return false
		}
		for _, key := range keys {
			got, err := probe.Digest(key, scope)
			if err != nil || (got.KeyVersion == want.KeyVersion && subtle.ConstantTimeCompare(got.Sum[:], want.Sum[:]) == 1) {
				return false
			}
		}
	}
	return true
}

func (s *Server) preAuthFeature(network identityhttp.NetworkConfig, f FeatureSet) (*identityhttp.Feature, error) {
	h := s.state.features.httpPreAuth
	if h == nil {
		return nil, nil
	}
	var owner sessionhttp.PreAuthService
	var err error
	if s.state.features.preauth != nil {
		owner, err = f.PreAuth()
	} else if s.state.features.passkey != nil {
		var passkeys *PasskeyService
		passkeys, err = f.Passkeys()
		owner = passkeyPreAuthHTTP{owner: passkeys}
	} else {
		err = identity.UnavailableError{}
	}
	if err != nil {
		return nil, err
	}
	c := sessionhttp.PreAuthConfig{Network: network, Service: owner, Rate: s.state.httpRate.limiter, Cookie: h.deployment.Cookie, Lifetime: h.lifetime, Origin: identityhttp.Origin(h.deployment.Origin), Action: h.action, CallbackURL: h.deployment.CallbackURL, PolicyID: h.policy, PolicyVersion: h.version, Now: time.Now, MaximumDuration: s.state.features.timeout}
	if err := s.configureSSOBreakGlassRecoveryPreAuth(&c); err != nil {
		return nil, err
	}
	if transfer := s.state.features.sessionTransfer; transfer != nil {
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "transfer-target", Service: composedPreAuth{state: s.state, issuer: transfer.opener}, Purpose: session.PreAuthSessionTransfer, Origin: transfer.target,
			Action: session.SessionTransferConsumeAction, PolicyID: transfer.policy, PolicyVersion: transfer.policyVersion})
	}
	if selected := s.state.features.socialOAuth; selected != nil && selected.signin != nil && selected.http != nil && selected.http.SigninStart {
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "oauth", Service: composedPreAuth{state: s.state, issuer: selected.signin.preauth}, Action: "identity.oauth.callback", CallbackURL: selected.signin.callback, PolicyID: selected.policy, PolicyVersion: uint64(selected.version)})
	}
	if preview := s.state.features.oauthProxyPreview; preview != nil && preview.http != nil {
		selected := s.state.features.socialOAuth
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "oauth-proxy", Service: composedPreAuth{state: s.state, issuer: selected.signin.preauth}, Action: "identity.oauth.callback", CallbackURL: selected.signin.callback, PolicyID: selected.policy, PolicyVersion: uint64(selected.version)})
	}
	if selected := s.state.features.enterpriseOIDC; selected != nil && selected.preauth != nil {
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "sso-oidc", Service: composedPreAuth{state: s.state, issuer: selected.preauth}, Action: enterpriseOIDCCallbackAction,
			CallbackURL: selected.successCallback, PolicyID: selected.policy, PolicyVersion: selected.version})
	}
	if selected := s.state.features.enterpriseOAuth2; selected != nil && selected.preauth != nil {
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "sso-oauth2", Service: composedPreAuth{state: s.state, issuer: selected.preauth}, Action: enterpriseOAuth2CallbackAction,
			CallbackURL: selected.successCallback, PolicyID: selected.policy, PolicyVersion: selected.version})
	}
	if selected := s.state.features.httpPasswordSignin; selected != nil {
		password, err := f.PasswordPreAuth()
		if err != nil {
			return nil, err
		}
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "password", Service: password, Action: "identity.password.signin", CallbackURL: selected.preauth.CallbackURL, PolicyID: selected.policy, PolicyVersion: selected.version})
	}
	if selected := s.state.features.httpPasswordSignup; selected != nil {
		owner, err := f.SignupPreAuth()
		if err != nil {
			return nil, err
		}
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "signup", Service: owner, Action: "identity.password.signup", CallbackURL: selected.preauth.CallbackURL, PolicyID: selected.policy, PolicyVersion: selected.version})
	}
	if selected := s.state.features.httpPasskey; selected != nil && selected.config.Signin {
		owner, err := f.Passkeys()
		if err != nil {
			return nil, err
		}
		n := selected.native.Flow
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "passkey", Service: passkeyPreAuthHTTP{owner: owner}, Action: n.Action, CallbackURL: n.CallbackURL, PolicyID: n.PolicyID, PolicyVersion: n.PolicyVersion})
	}
	if selected := s.state.features.httpPasskey; selected != nil && selected.config.Signup {
		owner, err := f.Passkeys()
		if err != nil {
			return nil, err
		}
		n := selected.native.Signup.Flow
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "passkey-signup", Service: passkeySignupPreAuthHTTP{owner: owner}, Action: n.Action, CallbackURL: n.CallbackURL, PolicyID: n.PolicyID, PolicyVersion: n.PolicyVersion})
	}
	var feature identityhttp.Feature
	if selected := s.state.features.httpAnonymous; selected != nil && selected.config.Signin {
		native := s.state.features.anonymous
		if native == nil || native.preauth == nil {
			return nil, identity.InvalidInputError{Field: "reference_http_anonymous_preauth"}
		}
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "anonymous", Service: composedPreAuth{state: s.state, issuer: native.preauth}, Action: "identity.anonymous.signin", CallbackURL: native.preauthConfig.CallbackURL, PolicyID: native.policy, PolicyVersion: native.version})
	}
	if username := s.state.features.httpUsername; username != nil {
		if selected := username.signup; selected != nil {
			owner, err := f.UsernameSignupPreAuth()
			if err != nil {
				return nil, err
			}
			c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "username-signup", Service: owner, Action: "identity.username.signup", CallbackURL: selected.preauth.CallbackURL, PolicyID: selected.policy, PolicyVersion: selected.version})
		}
		if selected := username.signin; selected != nil {
			owner, err := f.UsernameSigninPreAuth()
			if err != nil {
				return nil, err
			}
			c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "username", Service: owner, Action: "identity.username.signin", CallbackURL: selected.preauth.CallbackURL, PolicyID: selected.policy, PolicyVersion: selected.version})
		}
	}
	if selected := s.state.features.httpMagicLink; selected != nil {
		owner, err := f.MagicLinkPreAuth()
		if err != nil {
			return nil, err
		}
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "magic-link", Service: owner, Action: "identity.magic-link.consume", CallbackURL: selected.preauth.CallbackURL, PolicyID: selected.policy, PolicyVersion: selected.version})
	}
	if selected := s.state.features.httpPhoneSignin; selected != nil {
		owner, err := f.PhoneSigninPreAuth()
		if err != nil {
			return nil, err
		}
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "phone-password", Service: owner, IdentifierBinder: owner, Action: "identity.phone.password-signin", CallbackURL: selected.preauth.CallbackURL, PolicyID: selected.policy, PolicyVersion: selected.version})
	}
	if s.state.features.httpPhoneOTPSignin != nil {
		owner, err := f.PhoneOTPSigninPreAuth()
		if err != nil {
			return nil, err
		}
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "phone-otp", Service: owner, IdentifierBinder: owner, Action: "identity.phone.signin", CallbackURL: h.deployment.CallbackURL, PolicyID: h.policy, PolicyVersion: h.version})
	}
	if s.state.features.httpPhoneSignup != nil {
		owner, err := f.PhoneSignupPreAuth()
		if err != nil {
			return nil, err
		}
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "phone-signup", Service: owner, IdentifierBinder: owner, Action: phoneSignupAction, CallbackURL: h.deployment.CallbackURL, PolicyID: h.policy, PolicyVersion: h.version})
	}
	if s.state.features.httpPhonePasswordReset != nil {
		owner, err := f.PhonePasswordResetPreAuth()
		if err != nil {
			return nil, err
		}
		native := s.state.features.phonePasswordReset
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "phone-reset", Service: owner, IdentifierBinder: owner, Purpose: session.PreAuthPhonePasswordRecovery, Action: "identity.phone.password-reset-request", CallbackURL: native.preauthConfig.CallbackURL, PolicyID: native.policyID, PolicyVersion: native.policyVersion})
	}
	if s.state.features.httpEmailOTPReset != nil {
		owner, err := f.EmailOTPResetPreAuth()
		if err != nil {
			return nil, err
		}
		native := s.state.features.emailOTPReset
		c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "email-reset", Service: owner, IdentifierBinder: owner, Purpose: session.PreAuthEmailOTPPasswordRecovery, Action: session.EmailOTPPasswordRecoveryAction, PolicyID: native.policyID, PolicyVersion: native.policyVersion})
	}
	if h.accountSets != nil {
		feature, err = sessionhttp.NewPreAuthFeatureWithAccountSet(c, h.device, h.accountSets.key, h.accountSets.audience, nil)
	} else if h.device != nil {
		feature, err = sessionhttp.NewPreAuthFeatureWithBrowserDevice(c, *h.device)
	} else {
		feature, err = sessionhttp.NewPreAuthFeature(c)
	}
	if err != nil {
		return nil, err
	}
	return &feature, nil
}
