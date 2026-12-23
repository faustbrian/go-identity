package reference

import (
	"context"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	email "github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/session"
)

// HTTPEmailSigninConfiguration explicitly selects email OTP Send, consuming
// signin and original outcome recovery. Nil selects no OTP routes or metadata.
// Native OTP signin, HTTP original-flow initiation, its dedicated browser-device
// profile and strong HTTP rate storage are required. Address is owned email
// normalization policy; ActorID, PolicyRevision and TargetID are trusted
// deployment values, not request-controlled authority. The revision must match
// the native Send and signin query policies, with one exact authorization handle.
// Audience and session cookie are taken from the selected native issuer.
// This HTTP profile always selects native known-empty MFA generation fencing;
// missing or enrolled state denies rather than relying on a permissive callback.
// Apply its selected MFA-authority history before serving. Existing accounts
// require actual owner-provisioned factor state; absence is never backfilled.
type HTTPEmailSigninConfiguration struct {
	Address        email.AddressPolicy
	ActorID        identity.ActorID
	PolicyRevision authorization.Revision
	TargetID       string
	// RequestDeliveryLocales lets email OTP Send select a delivery template
	// language from the native OTP locale chain. The default ignores request
	// language. It does not change response content or store a preference.
	RequestDeliveryLocales bool
	// Check opts in to GET /v1/otp/check over the same native Send owner: a
	// non-consuming, separately capped check of the original-flow code. The
	// code travels only in a request header. False mounts no check route.
	Check bool
}

// Format redacts deployment and normalization policy.
func (HTTPEmailSigninConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HTTPEmailSigninConfiguration(redacted)")
}

// MarshalJSON rejects implicit runtime configuration export.
func (HTTPEmailSigninConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_serialization"}
}

// MarshalText rejects implicit runtime configuration export.
func (HTTPEmailSigninConfiguration) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_serialization"}
}

type emailSigninHTTPState struct {
	config          HTTPEmailSigninConfiguration
	sessionCookie   session.CookiePolicy
	audience        string
	deliveryLocales []string
	check           *otppg.CheckService
	checkRate       *identityhttp.ChallengeVerificationRateLimiter
}

func (s *emailSigninHTTPState) close() {
	if s != nil && s.checkRate != nil {
		_ = s.checkRate.Close()
	}
}

// composeEmailSigninCheck builds the selected native check owner over the
// graph's own Send owner and its rate.verify limiter. It runs after the Send
// owner exists; a failure leaves nothing owned.
func composeEmailSigninCheck(c StoreConfiguration, state *emailSigninHTTPState, sender *otppg.SendService, rate *httpRateState) error {
	if state == nil || !state.config.Check {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_email_signin_check"}
	if sender == nil || rate == nil || c.HTTPRate == nil || c.OTP == nil || c.OTP.Signin == nil || c.OTP.Signin.Coordinator.QueryPolicy == nil {
		return invalid
	}
	check, err := otppg.NewCheckService(sender, otppg.CheckConfig{Coordinator: c.OTP.Signin.Coordinator, CurrentAttemptKeyVersion: c.OTP.Signin.CurrentAttemptKeyVersion})
	if err != nil {
		return invalid
	}
	limiter, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: rate.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration})
	if err != nil {
		return invalid
	}
	state.check, state.checkRate = check, limiter
	return nil
}

func composeEmailSigninHTTP(c StoreConfiguration, preauth *preAuthHTTPState) (*emailSigninHTTPState, error) {
	if c.HTTPEmailSignin == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_email_signin"}
	if c.OTP == nil || c.OTP.Signin == nil || preauth == nil || preauth.device == nil || c.HTTPRate == nil || c.OTP.Signin.Coordinator.QueryPolicy == nil {
		return nil, invalid
	}
	p := *c.HTTPEmailSignin
	query := c.OTP.Signin.Coordinator.QueryPolicy
	if p.PolicyRevision == 0 || uint64(p.PolicyRevision) != c.OTP.RequestKeys.Policy.PolicyVersion || uint64(p.PolicyRevision) != query.PolicyVersion || !sameServerAuthorization(c.OTP.RequestKeys.Policy.Authorization, query.Authorization) {
		return nil, invalid
	}
	if _, err := email.NewAddressParser(p.Address); err != nil {
		return nil, invalid
	}
	state := &emailSigninHTTPState{config: p, sessionCookie: c.OTP.Signin.Issuer.Cookie, audience: c.OTP.Signin.Profile.Audience}
	if p.RequestDeliveryLocales {
		state.deliveryLocales = slices.Clone(c.OTP.LocaleChain)
	}
	return state, nil
}

// The composed OTP handles expose the native replay probe, so the send route
// skips only its destination bucket for committed replays.
var (
	_ otphttp.KeyedSendReplayer      = composedOTP{}
	_ otphttp.KeyedPhoneSendReplayer = composedPhoneOTPSignin{}
)

func (s *Server) emailSigninFeature(network identityhttp.NetworkConfig, f FeatureSet, localization *otphttp.SigninLocalizationConfig) (*identityhttp.Feature, error) {
	h := s.state.features.httpEmailSignin
	if h == nil {
		if localization != nil {
			return nil, identity.InvalidInputError{Field: "reference_otp_signin_localization"}
		}
		return nil, nil
	}
	// Recovery's native envelope contains 12 object members and a 32-byte
	// digest array. The shared decoder counts both members and array elements;
	// Recovery's nested attempt and digest require depth three. Smaller limits
	// would advertise a route that cannot accept any recovery.
	if network.Limits.MaximumFields < 44 || network.Limits.MaximumDepth < 3 {
		return nil, identity.InvalidInputError{Field: "reference_http_email_signin"}
	}
	p := s.state.features.httpPreAuth
	owner, err := f.OTP()
	if err != nil {
		return nil, err
	}
	signin, err := f.OTPSignin()
	if err != nil {
		return nil, err
	}
	source, err := f.OTPSigninSource()
	if err != nil {
		return nil, err
	}
	common := h.config
	rate := s.state.httpRate.limiter
	origin := identityhttp.Origin(p.deployment.Origin)
	timeout := s.state.features.timeout
	send := otphttp.EmailSigninSendConfig{Network: network, Service: owner, Rate: rate, Origin: origin, FlowCookie: p.deployment.Cookie, Device: *p.device, Address: common.Address, ActorID: common.ActorID, PolicyRevision: common.PolicyRevision, TargetID: common.TargetID, Now: time.Now, MaximumDuration: timeout}
	if common.RequestDeliveryLocales {
		send, err = otphttp.SelectEmailSigninSendDeliveryLocales(send, h.deliveryLocales)
		if err != nil {
			return nil, err
		}
	}
	if s.state.features.otpSendCaptcha {
		send.Captcha, err = f.OTPSendCaptcha()
		if err != nil {
			return nil, err
		}
	}
	finish := otphttp.SigninConfig{Network: network, Service: signin, Source: source, Rate: rate, Origin: origin, FlowCookie: p.deployment.Cookie, SessionCookie: h.sessionCookie, ActorID: common.ActorID, PolicyRevision: common.PolicyRevision, Audience: h.audience, Now: time.Now, MaximumDuration: timeout}
	if s.state.features.otpSigninCaptcha {
		finish.Captcha, err = f.OTPSigninCaptcha()
		if err != nil {
			return nil, err
		}
	}
	recovery := otphttp.SigninRecoveryConfig{Network: network, Service: signin, Rate: rate, Origin: origin, FlowCookie: p.deployment.Cookie, ActorID: common.ActorID, PolicyRevision: common.PolicyRevision, MaximumDuration: timeout}
	var feature identityhttp.Feature
	if localization != nil {
		feature, err = otphttp.NewEmailSigninFeatureWithLocalization(send, finish, recovery, *localization)
	} else {
		feature, err = otphttp.NewEmailSigninFeature(send, finish, recovery)
	}
	if err != nil {
		return nil, err
	}
	if h.check != nil {
		check, err := otphttp.NewCheckFeature(otphttp.CheckConfig{Network: network, Service: guardedOTPCheck{state: s.state}, Rate: h.checkRate, Origin: origin, FlowCookie: p.deployment.Cookie, ActorID: common.ActorID, PolicyRevision: common.PolicyRevision, MaximumDuration: timeout})
		if err != nil {
			return nil, err
		}
		operations := feature.Operations()
		for _, op := range check.Operations() {
			// The signin feature already declares the original flow scheme.
			op.Wire.SecuritySchemes = nil
			operations = append(operations, op)
		}
		feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/otp", Operations: operations})
		if err != nil {
			return nil, err
		}
	}
	return &feature, nil
}

// guardedOTPCheck runs the selected check owner inside the graph lifetime.
type guardedOTPCheck struct{ state *storeState }

// Check meters one non-consuming comparison of the original-flow code.
func (g guardedOTPCheck) Check(ctx context.Context, r otp.CheckRequest) (otp.CheckResult, error) {
	w, done, err := g.state.enterFeature(ctx, true)
	if err != nil {
		return otp.CheckResult{}, err
	}
	defer done()
	h := g.state.features.httpEmailSignin
	if h == nil || h.check == nil {
		return otp.CheckResult{}, identity.UnavailableError{}
	}
	return h.check.Check(w, r)
}

// RecoverCheck observes one original check outcome without comparing again.
func (g guardedOTPCheck) RecoverCheck(ctx context.Context, r otp.CheckRecoveryRequest) (otp.CheckResult, error) {
	w, done, err := g.state.enterFeature(ctx, true)
	if err != nil {
		return otp.CheckResult{}, err
	}
	defer done()
	h := g.state.features.httpEmailSignin
	if h == nil || h.check == nil {
		return otp.CheckResult{}, identity.UnavailableError{}
	}
	return h.check.RecoverCheck(w, r)
}
