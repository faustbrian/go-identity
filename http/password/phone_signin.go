package passwordhttp

import (
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// NewPhoneSigninHandler selects only POST /v1/phone/password-signin. Closed JSON
// requires flowID, phoneNumber, password and callbackURL, with optional remember.
// The native phone-enabled owner must enforce the original target-bound flow,
// verified canonical phone, current credential/account and factor authority.
// MFAContinuation selects challenge-only results for enrolled accounts,
// delivered as X-MFA-Token; this adapter never enables enrollment or OTP. Other cookie,
// rate, timeout, response-custody and recovery semantics match NewSigninHandler.
func NewPhoneSigninHandler(c SigninConfig) (http.Handler, error) {
	return NewPhoneSigninHandlerWithMiddleware(c, nil)
}

// NewPhoneSigninHandlerWithMiddleware freezes typed execution phases. Borrowed
// owners must remain concurrency-safe and outlive requests; construction is IO
// free. Hooks observe opaque SigninState, not credentials or current authority.
func NewPhoneSigninHandlerWithMiddleware(c SigninConfig, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	return newSigninHandler(c, m, phoneSigninProfile)
}

// NewPhoneSigninFeature explicitly contributes only phone/password signin and
// its canonical wire contract under identity/phone. Compositions also selecting
// phone enrollment must combine operation descriptors under one phone feature;
// constructing this feature enables no other route or provider dependency.
func NewPhoneSigninFeature(c SigninConfig) (identityhttp.Feature, error) {
	return NewPhoneSigninFeatureWithMiddleware(c, nil)
}

// NewPhoneSigninFeatureWithCaptcha explicitly selects CAPTCHA admission for
// POST /v1/phone/password-signin. The same Service must also implement
// SigninWithCaptcha(context.Context, password.SigninRequest, []byte)
// (password.SigninResult, error). Closed JSON additionally requires captchaToken,
// an exact 1..8192-byte UTF-8 string borrowed only for the native call and cleared
// after the request. Provider verification and target-bound flow consumption
// remain native-owned; no ordinary signin fallback or other phone route is
// selected. With MFAContinuation an enrolled account receives the
// challenge-only result; completion asks for no CAPTCHA. Construction
// performs no IO.
func NewPhoneSigninFeatureWithCaptcha(c SigninConfig) (identityhttp.Feature, error) {
	if nilOwner(c.Service) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	signin, ok := c.Service.(captchaSigninService)
	if !ok {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	op, err := signinOperationProfileSelected(c, nil, phoneSigninProfile, nil, nil, signin)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/phone", Operations: []identityhttp.OperationDescriptor{op}})
}

// NewPhoneSigninFeatureWithSigninCSRFCookie additionally delivers the original
// session synchronizer in a separate browser-readable cookie on a fresh
// committed phone password signin, as NewFeatureWithSigninCSRFCookie does for
// email signin. The cookie must be distinct from the signin's flow, device,
// session and optional last-login method cookies; it keeps the original
// Remember lifetime and never carries the session bearer. Construction
// performs no IO.
func NewPhoneSigninFeatureWithSigninCSRFCookie(c SigninConfig, policy session.CSRFCookiePolicy) (identityhttp.Feature, error) {
	if _, err := policy.DeletionAttributes(); err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	op, err := signinOperationProfileSelected(c, nil, phoneSigninProfile, nil, &policy, nil)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/phone", Operations: []identityhttp.OperationDescriptor{op}})
}

// NewPhoneSigninFeatureWithMiddleware binds trusted middleware to the selected
// native phases. With MFAContinuation false, enrolled or unsupported factor
// authority must deny natively rather than downgrade to single-factor
// authentication.
func NewPhoneSigninFeatureWithMiddleware(c SigninConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	op, err := signinOperationProfile(c, m, phoneSigninProfile)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/phone", Operations: []identityhttp.OperationDescriptor{op}})
}
