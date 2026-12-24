package reference

import (
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	phonehttp "github.com/faustbrian/go-identity/http/phone"
	"github.com/faustbrian/go-identity/session"
)

// HTTPPhoneSignupConfiguration opts into the original phone-signup browser
// preparation and canonical Send/Verify pair. Neither actor nor policy is a
// client input. Existing phone replacement cannot share these routes.
type HTTPPhoneSignupConfiguration struct {
	ActorID        identity.ActorID
	PolicyRevision authorization.Revision
}

// Format redacts configured deployment authority.
func (HTTPPhoneSignupConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPPhoneSignupConfiguration(redacted)"))
}

// MarshalJSON denies implicit runtime configuration export.
func (HTTPPhoneSignupConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit runtime configuration export.
func (HTTPPhoneSignupConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type phoneSignupHTTPState struct {
	config    HTTPPhoneSignupConfiguration
	common    *emailOTPVerificationHTTPState
	cookie    session.CookiePolicy
	audience  string
	ownedRate bool
}

func (h *phoneSignupHTTPState) close() {
	if h.ownedRate {
		_ = h.common.rate.Close()
	}
}

func composePhoneSignupHTTP(c StoreConfiguration, native *phoneSignupState, original *preAuthHTTPState, enrollment *emailOTPVerificationHTTPState, sessions *sessionState, shared *httpRateState) (*phoneSignupHTTPState, error) {
	if c.HTTPPhoneSignup == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_phone_signup"}
	if native == nil || original == nil || original.device == nil || sessions == nil || shared == nil || c.HTTPPhoneChange != nil {
		return nil, invalid
	}
	p, o := *c.HTTPPhoneSignup, c.OTP.Signin
	query := o.Coordinator.QueryPolicy
	if p.ActorID == "" || p.PolicyRevision == 0 || query == nil || uint64(p.PolicyRevision) != query.PolicyVersion ||
		uint64(p.PolicyRevision) != c.PhoneSignup.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(c.PhoneSignup.RequestKeys.Policy.Authorization, query.Authorization) ||
		o.Issuer.Cookie != c.Session.Native.Cookie || o.Profile.Audience != c.Session.Native.Validation.Audience ||
		o.Session.Schema != c.Session.Native.Execution.Repository.Schema {
		return nil, invalid
	}
	var common *emailOTPVerificationHTTPState
	if enrollment != nil {
		if enrollment.origin != identityhttp.Origin(original.deployment.Origin) || enrollment.revision != p.PolicyRevision {
			return nil, invalid
		}
		common = enrollment
	} else {
		var err error
		common, err = composeEmailOTPHTTPState(c, HTTPEmailOTPVerificationConfiguration{Origin: original.deployment.Origin, Device: *original.device, PolicyRevision: p.PolicyRevision}, uint64(p.PolicyRevision), sessions, shared)
		if err != nil {
			return nil, err
		}
	}
	return &phoneSignupHTTPState{config: p, common: common, cookie: o.Issuer.Cookie, audience: o.Profile.Audience, ownedRate: enrollment == nil}, nil
}

func (s *Server) newPhoneSignupHTTPFeature(network identityhttp.NetworkConfig, f FeatureSet, enrollment *phonehttp.VerificationConfig) (*identityhttp.Feature, error) {
	h, p := s.state.features.httpPhoneSignup, s.state.features.httpPreAuth
	if network.Limits.MaximumFields < 45 || network.Limits.MaximumDepth < 3 {
		return nil, identity.InvalidInputError{Field: "reference_http_phone_signup"}
	}
	owner, err := f.PhoneSignup()
	if err != nil {
		return nil, err
	}
	feature, err := phonehttp.NewSignupVerificationFeature(phonehttp.SignupVerificationConfig{
		Network: network, Origin: h.common.origin, FlowCookie: p.deployment.Cookie, SessionCookie: h.cookie, Device: *p.device,
		SignupSend: owner, SignupVerify: owner, NumberPolicy: s.state.features.phoneSignup.policy,
		DeliveryRate: s.state.httpRate.limiter, VerificationRate: h.common.rate,
		ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: h.audience, Now: h.common.now, MaximumDuration: s.state.features.timeout,
	}, enrollment)
	if err != nil {
		return nil, err
	}
	return &feature, nil
}
