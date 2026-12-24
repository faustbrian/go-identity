package reference

import (
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// HTTPPasswordSigninConfiguration explicitly selects browser password login and
// the password method on shared original-flow initiation. Nil exposes neither
// login nor method metadata. Native password signin, its PreAuth owner, shared
// HTTP rate admission and original browser-device profile are required. ActorID
// and revision are trusted service policy; callback, keys, cookies, lifetime and
// audience are taken from selected native owners, never independently defaulted.
type HTTPPasswordSigninConfiguration struct {
	ActorID        identity.ActorID
	PolicyRevision authorization.Revision
}

// Format hides trusted service policy.
func (HTTPPasswordSigninConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HTTPPasswordSigninConfiguration(redacted)")
}

// MarshalJSON rejects implicit runtime composition export.
func (HTTPPasswordSigninConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_serialization"}
}

// MarshalText rejects implicit runtime composition export.
func (HTTPPasswordSigninConfiguration) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_serialization"}
}

type passwordSigninHTTPState struct {
	config           HTTPPasswordSigninConfiguration
	preauth          PasswordPreAuthConfiguration
	sessionCookie    session.CookiePolicy
	audience, policy string
	version          uint64
	mfaContinuation  bool
}

const passwordSigninLocalizationField = "reference_password_signin_localization"

// NewServerWithPasswordSigninLocalization adds translated display text to
// public email password-signin errors on an explicitly selected graph. It has
// NewServer's ownership and validation rules and does not select signin itself.
// The HTTP owner validates and snapshots the catalogs; other routes and
// successful responses do not use this selection.
func NewServerWithPasswordSigninLocalization(c ReferenceConfig, d ReferenceDependencies, f FeatureSet, localization passwordhttp.SigninLocalizationConfig) (*Server, error) {
	return newServer(c, d, f, passwordLocalizationSelection{signin: &localization})
}

func composePasswordSigninHTTP(c StoreConfiguration, original *preAuthHTTPState) (*passwordSigninHTTPState, error) {
	if c.HTTPPasswordSignin == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_password_signin"}
	if c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.HTTPRate == nil || original == nil || original.device == nil {
		return nil, invalid
	}
	p, n, selection := *c.PasswordSignin.PreAuth, c.PasswordSignin.Native, *c.HTTPPasswordSignin
	if n.Transport != password.CookieSignin {
		return nil, invalid
	}
	if selection.ActorID == "" || selection.ActorID != p.ActorID || selection.PolicyRevision == 0 || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || uint64(selection.PolicyRevision) != n.Coordinator.QueryPolicy.PolicyVersion || uint64(selection.PolicyRevision) != n.Coordinator.AdmissionPolicy.PolicyVersion || p.FlowTTL != 5*time.Minute || p.Origin != original.deployment.Origin {
		return nil, invalid
	}
	flow, err := p.Cookie.DeletionAttributes()
	base, e := original.deployment.Cookie.DeletionAttributes()
	if err != nil || e != nil || flow.Name != "__Host-identity_flow" || flow.String() != base.String() {
		return nil, invalid
	}
	return &passwordSigninHTTPState{config: selection, preauth: p, sessionCookie: n.Issuance.Cookie, audience: n.Profile.Audience, policy: n.PolicyID, version: n.Coordinator.AdmissionPolicy.PolicyVersion, mfaContinuation: c.PasswordSignin.MFA != nil}, nil
}

func (s *Server) passwordSigninHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*passwordhttp.SigninConfig, error) {
	h := s.state.features.httpPasswordSignin
	if h == nil {
		return nil, nil
	}
	p := s.state.features.httpPreAuth
	if p == nil || p.device == nil || s.state.httpRate == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_password_signin"}
	}
	owner, err := f.PasswordSignin()
	if err != nil {
		return nil, err
	}
	// Retain the exact selected graph handle, including its optional CAPTCHA
	// port, rather than rebuilding an ordinary signin owner for HTTP.
	native, ok := owner.(passwordhttp.SigninService)
	if !ok {
		return nil, identity.InvalidInputError{Field: "reference_http_password_signin"}
	}
	config := passwordhttp.SigninConfig{Network: network, Service: native, Rate: s.state.httpRate.limiter, Origin: identityhttp.Origin(h.preauth.Origin), CallbackURL: h.preauth.CallbackURL, Lifetime: p.lifetime, FlowCookie: h.preauth.Cookie, SessionCookie: h.sessionCookie, Device: *p.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: h.audience, Now: time.Now, MaximumDuration: s.state.features.timeout}
	config.MFAContinuation = h.mfaContinuation
	if sessionHTTP := s.state.features.httpSession; sessionHTTP != nil {
		config.LastLoginMethod = sessionHTTP.config.LastLoginMethod
	}
	return &config, nil
}

// Each canonical owner contributes once, even when reset and signin coexist.
func (s *Server) passwordFeature(network identityhttp.NetworkConfig, f FeatureSet, localization passwordLocalizationSelection) (*identityhttp.Feature, error) {
	config, err := s.passwordResetHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	if localization.resetRequest != nil {
		if config.ResetRequest == nil {
			return nil, identity.InvalidInputError{Field: passwordResetRequestLocalizationField}
		}
		config.ResetRequest.Localization = localization.resetRequest
	}
	if localization.resetComplete != nil {
		if config.ResetComplete == nil {
			return nil, identity.InvalidInputError{Field: passwordResetCompletionLocalizationField}
		}
		config.ResetComplete.Localization = localization.resetComplete
	}
	config.Signin, err = s.passwordSigninHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	if localization.trustedDeviceSignin {
		if err := s.selectPasswordTrustedDeviceSignin(f, config.Signin); err != nil {
			return nil, err
		}
	}
	if localization.signin != nil && config.Signin == nil {
		return nil, identity.InvalidInputError{Field: passwordSigninLocalizationField}
	}
	config.Signup, err = s.passwordSignupHTTPConfig(network, f)
	if err != nil {
		return nil, err
	}
	if localization.signup != nil && config.Signup == nil {
		return nil, identity.InvalidInputError{Field: passwordSignupLocalizationField}
	}
	if err := s.passwordProtectionHTTPConfig(network, f, &config, localization.change); err != nil {
		return nil, err
	}
	if localization.verification != nil {
		if config.BrowserDeviceBearerVerification == nil {
			return nil, identity.InvalidInputError{Field: passwordVerificationLocalizationField}
		}
		config.BrowserDeviceBearerVerification.Verification.Localization = localization.verification
	}
	firstPassword, err := s.firstPasswordFeature(network, f)
	if err != nil {
		return nil, err
	}
	adminPasswordSet, err := s.adminPasswordSetFeature(network, f)
	if err != nil {
		return nil, err
	}
	if config.ResetRequest == nil && config.ResetComplete == nil && config.Signin == nil && config.Signup == nil && config.Change == nil && config.CookieVerification == nil && config.BrowserDeviceBearerVerification == nil {
		if firstPassword == nil {
			return adminPasswordSet, nil
		}
		if adminPasswordSet != nil {
			combined, combineErr := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/password", Operations: append(firstPassword.Operations(), adminPasswordSet.Operations()...)})
			return &combined, combineErr
		}
		return firstPassword, nil
	}
	var feature identityhttp.Feature
	resetCaptcha := config.ResetRequest != nil && s.state.features.resetCaptcha
	signinCaptcha := config.Signin != nil && s.state.features.signinCaptcha
	oidcIssuer := s.state.features.oauthConfidentialOIDC
	withLogout := oidcIssuer != nil && oidcIssuer.transport != nil && oidcIssuer.logout != nil
	// OIDC logout has a distinct CSRF delivery profile.
	if withLogout && (localization.signin != nil || localization.signup != nil || resetCaptcha || signinCaptcha) {
		return nil, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_logout_password_profile"}
	}
	switch {
	case withLogout:
		feature, err = passwordhttp.NewFeatureWithSigninCSRFCookie(config, oidcIssuer.logout.config.CSRFCookie)
		if err != nil {
			return nil, err
		}
	case signinCaptcha && localization.signin != nil:
		feature, err = passwordhttp.NewFeatureWithSigninCaptchaAndLocalization(config, *localization.signin)
		if err != nil {
			return nil, identity.InvalidInputError{Field: passwordSigninLocalizationField}
		}
	case localization.signin != nil:
		feature, err = passwordhttp.NewFeatureWithSigninLocalization(config, *localization.signin)
		if err != nil {
			return nil, identity.InvalidInputError{Field: passwordSigninLocalizationField}
		}
	case localization.signup != nil:
		feature, err = passwordhttp.NewFeatureWithSignupLocalization(config, *localization.signup)
		if err != nil {
			return nil, identity.InvalidInputError{Field: passwordSignupLocalizationField}
		}
	case resetCaptcha:
		feature, err = passwordhttp.NewFeatureWithResetRequestCaptcha(config)
		if err != nil {
			return nil, err
		}
	default:
		feature, err = passwordhttp.NewFeature(config)
		if err != nil {
			return nil, err
		}
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		return nil, err
	}
	if resetCaptcha && (localization.signin != nil || localization.signup != nil) {
		if err := selectLocalizedGraphResetCaptcha(ops, config.ResetRequest); err != nil {
			return nil, err
		}
	}
	// The combined constructor already registered the localized CAPTCHA
	// descriptor. Replacing it with the standalone one would lose localization.
	if signinCaptcha && localization.signin == nil {
		if err := selectGraphSigninCaptcha(ops, config.Signin); err != nil {
			return nil, err
		}
	}
	for i := range ops {
		id := ops[i].Record.OperationID
		if id == "identity.password.verify" || id == "identity.password.change" {
			ops[i].Handler = s.guardPasswordProtectionLifetime(ops[i].Handler, id)
		}
	}
	if firstPassword != nil {
		ops = append(ops, firstPassword.Operations()...)
	}
	if adminPasswordSet != nil {
		ops = append(ops, adminPasswordSet.Operations()...)
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/password", Operations: ops})
	return &feature, err
}

// Select only the signin descriptor so independently selected signup text,
// reset CAPTCHA and password-protection operations keep their native profiles.
func selectGraphSigninCaptcha(operations []identityhttp.OperationDescriptor, signin *passwordhttp.SigninConfig) error {
	feature, err := passwordhttp.NewFeatureWithSigninCaptcha(passwordhttp.FeatureConfig{Signin: signin})
	if err != nil {
		return err
	}
	selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		return err
	}
	if len(selected) != 1 || selected[0].Record.OperationID != "identity.password.signin" {
		return invalidPasswordSigninCaptcha()
	}
	for i, operation := range operations {
		if operation.Record.OperationID == selected[0].Record.OperationID {
			operations[i] = selected[0]
			return nil
		}
	}
	return invalidPasswordSigninCaptcha()
}

// The localized constructor already selects the other password routes. Swap
// only its reset request descriptor, keeping sibling handlers and schemas.
func selectLocalizedGraphResetCaptcha(operations []identityhttp.OperationDescriptor, request *passwordhttp.ResetRequestConfig) error {
	feature, err := passwordhttp.NewFeatureWithResetRequestCaptcha(passwordhttp.FeatureConfig{ResetRequest: request})
	if err != nil {
		return err
	}
	selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		return err
	}
	if len(selected) != 1 || selected[0].Record.OperationID != "identity.password.reset-request" {
		return invalidPasswordResetCaptcha()
	}
	for i, operation := range operations {
		if operation.Record.OperationID == selected[0].Record.OperationID {
			operations[i] = selected[0]
			return nil
		}
	}
	return invalidPasswordResetCaptcha()
}
