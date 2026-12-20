package reference

import (
	"context"
	"fmt"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/risk"
)

// OTPSigninCaptchaConfiguration selects a bounded verifier and native one-use
// evidence store for anonymous email OTP signin. Leave Replay.Policy and
// Issuer.Replay/Executor unset; the graph supplies policy and execution owners.
type OTPSigninCaptchaConfiguration PasswordSignupCaptchaConfiguration

func (OTPSigninCaptchaConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.OTPSigninCaptchaConfiguration(redacted)"))
}
func (OTPSigninCaptchaConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (OTPSigninCaptchaConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// ComposeStoresWithOTPSigninCaptcha explicitly composes OTP signin CAPTCHA.
// It selects no named provider and performs no IO. Install the selected native
// migrations before using the graph. Plain Signin remains fail-closed.
func ComposeStoresWithOTPSigninCaptcha(c StoreConfiguration, d ReferenceDependencies, captcha OTPSigninCaptchaConfiguration) (StoreSet, error) {
	if c.OTP == nil || c.OTP.Signin == nil || c.Delivery == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_otp_signin_captcha"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{otpSigninCaptcha: &captcha})
}

func selectOTPSigninCaptchaRisk(c StoreConfiguration) (StoreConfiguration, error) {
	base := c.Velocity.Native.Policy
	if c.DurableAdmission != nil {
		base = c.DurableAdmission.Policy
	}
	selected, err := base.WithOTPSigninCaptcha()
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

// OTPSigninCaptchaService consumes provider response and OTP only through the
// selected native owner. Recovery never repeats verification or credentials.
type OTPSigninCaptchaService interface {
	SigninWithCaptcha(context.Context, otp.SigninRequest, []byte) (otp.SigninResult, error)
	RecoverSignin(context.Context, otp.SigninRecoveryRequest) (otp.SigninResult, error)
}

// OTPSigninCaptcha returns a lifetime-guarded handle only for explicit selection.
func (f FeatureSet) OTPSigninCaptcha() (OTPSigninCaptchaService, error) {
	if _, err := f.OTPSignin(); err != nil {
		return nil, err
	}
	s := f.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.features.otpSigninCaptcha {
		return nil, identity.UnavailableError{}
	}
	return composedOTPSignin{state: s}, nil
}

func (f composedOTPSignin) SigninWithCaptcha(ctx context.Context, r otp.SigninRequest, token []byte) (otp.SigninResult, error) {
	w, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return otp.SigninResult{}, err
	}
	defer done()
	if !f.state.features.otpSigninCaptcha || f.state.tenants[string(r.TenantID)] == nil {
		return otp.SigninResult{}, identity.UnavailableError{}
	}
	return f.state.features.signin.SigninWithCaptcha(w, r, token)
}
