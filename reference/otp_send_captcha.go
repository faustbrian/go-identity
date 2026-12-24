package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/risk"
)

// OTPSendCaptchaConfiguration selects a bounded verifier and native one-use
// evidence store for the public anonymous pre-auth email OTP send. Leave
// Replay.Policy and Issuer.Replay/Executor unset; the graph supplies policy
// and execution owners. It shares the CAPTCHA evidence schema rules of the
// other selected profiles, including all-or-none managed site configuration.
type OTPSendCaptchaConfiguration PasswordSignupCaptchaConfiguration

func (OTPSendCaptchaConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.OTPSendCaptchaConfiguration(redacted)"))
}
func (OTPSendCaptchaConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (OTPSendCaptchaConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// ComposeStoresWithOTPSendCaptcha explicitly composes CAPTCHA-required email
// OTP send. It selects no named provider and performs no IO. Install the
// selected native migrations before using the graph. Plain Send fails closed.
func ComposeStoresWithOTPSendCaptcha(c StoreConfiguration, d ReferenceDependencies, captcha OTPSendCaptchaConfiguration) (StoreSet, error) {
	if c.OTP == nil || c.Delivery == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_otp_send_captcha"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{otpSendCaptcha: &captcha})
}

// ComposeStoresWithOTPCaptcha composes CAPTCHA-required OTP signin and OTP
// send in one graph. Both profiles must share the evidence schema, envelope
// keys, replay scope and managed-site selection, so a provider response is
// accepted by one route at most. It selects no provider and performs no IO.
func ComposeStoresWithOTPCaptcha(c StoreConfiguration, d ReferenceDependencies, signin OTPSigninCaptchaConfiguration, send OTPSendCaptchaConfiguration) (StoreSet, error) {
	if c.OTP == nil || c.OTP.Signin == nil || c.Delivery == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_otp_captcha"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{otpSigninCaptcha: &signin, otpSendCaptcha: &send})
}

func selectOTPSendCaptchaRisk(c StoreConfiguration) (StoreConfiguration, error) {
	base := c.Velocity.Native.Policy
	if c.DurableAdmission != nil {
		base = c.DurableAdmission.Policy
	}
	selected, err := base.WithOTPSendCaptcha()
	if err != nil {
		return StoreConfiguration{}, err
	}
	if c.DurableAdmission != nil {
		copy := *c.DurableAdmission
		copy.Policy = selected
		c.DurableAdmission = &copy
	} else {
		c.Velocity.Native.Policy = selected
	}
	return c, nil
}

// OTPSendCaptchaService sends only through the selected native owner. Empty
// locales keeps the configured delivery language.
// CaptchaRejected reports a definite provider rejection whose key is usable
// again at once.
type OTPSendCaptchaService interface {
	SendWithLocalesAndCaptcha(context.Context, otp.SendRequest, []string, []byte) (otp.SendResult, error)
	CaptchaRejected(error) bool
}

// OTPSendCaptcha returns a lifetime-guarded handle only for explicit selection.
func (f FeatureSet) OTPSendCaptcha() (OTPSendCaptchaService, error) {
	if _, err := f.OTP(); err != nil {
		return nil, err
	}
	s := f.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.features.otpSendCaptcha {
		return nil, identity.UnavailableError{}
	}
	return composedOTP{state: s}, nil
}

func (f composedOTP) SendWithLocalesAndCaptcha(ctx context.Context, r otp.SendRequest, locales []string, token []byte) (otp.SendResult, error) {
	w, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return otp.SendResult{}, err
	}
	defer done()
	if !f.state.features.otpSendCaptcha || f.state.features.otp == nil || f.state.tenants[string(r.TenantID)] == nil {
		return otp.SendResult{}, identity.UnavailableError{}
	}
	// Never discard the native result on cancellation; see Send.
	return f.state.features.otp.SendWithLocalesAndCaptcha(w, r, locales, token)
}

// CaptchaRejected classifies only the selected native owner's rejection.
func (f composedOTP) CaptchaRejected(err error) bool {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	return f.state.features != nil && f.state.features.otpSendCaptcha && f.state.features.otp != nil && f.state.features.otp.CaptchaRejected(err)
}
