package passwordhttp

import (
	"fmt"
	"io"
	"log/slog"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// FeatureConfig selects only the non-nil operations as one password-owned
// contribution. At least one is required. Change may select cookie or bearer;
// BearerVerification is bearer-only and never inherits Change's cookie policy.
// Configurations are copied during construction; do not mutate them concurrently.
// Their native owners remain borrowed and must outlive requests.
// BrowserDeviceBearerVerification selects explicit signed correlation instead
// of generic BearerVerification. CookieVerification selects the distinct native
// cookie port. Selecting more than one verification variant denies.
// ResetRequest selects only initiation; it does not implicitly expose completion.
type FeatureConfig struct {
	ResetRequest                    *ResetRequestConfig
	ResetComplete                   *ResetCompleteConfig
	ResetInspect                    *ResetInspectConfig
	Signup                          *SignupConfig
	Signin                          *SigninConfig
	Change                          *ChangeConfig
	BearerVerification              *BearerVerificationConfig
	BrowserDeviceBearerVerification *BrowserDeviceBearerVerificationConfig
	CookieVerification              *CookieVerificationConfig
}

// Format redacts borrowed runtime configuration.
func (FeatureConfig) Format(s fmt.State, _ rune) {
	io.WriteString(s, "passwordhttp.FeatureConfig(redacted)")
}

// MarshalJSON denies implicit runtime configuration export.
func (FeatureConfig) MarshalJSON() ([]byte, error) { return nil, password.ErrSensitiveSerialization }

// MarshalText denies implicit text and map-key export.
func (FeatureConfig) MarshalText() ([]byte, error) { return nil, password.ErrSensitiveSerialization }

// LogValue returns a fixed redacted marker.
func (FeatureConfig) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.FeatureConfig(redacted)")
}

// NewFeature contributes exactly the selected real handlers and wire schemas.
// Combining change and verification here avoids duplicate owner contributions;
// consumers must not independently select the standalone factories together.
// Invalid selected dependencies return no partial feature. Construction performs
// no native IO, global registration or route/metadata publication.
func NewFeature(c FeatureConfig) (identityhttp.Feature, error) {
	return NewFeatureWithMiddleware(c, nil)
}

// NewFeatureWithSigninCSRFCookie additionally delivers the original session
// synchronizer in a separate browser-readable cookie on fresh committed email
// password signin. Signin is required. The selected cookie must be distinct
// from its flow, device, session, optional last-login method and selected
// sibling session cookies. It
// retains the original Remember lifetime and never carries the session bearer.
// Other operations, response bodies and the X-CSRF-Token header are unchanged.
// Construction performs no IO; native owners remain borrowed.
func NewFeatureWithSigninCSRFCookie(c FeatureConfig, policy session.CSRFCookiePolicy) (identityhttp.Feature, error) {
	if c.Signin == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var siblingCookies []session.CookiePolicy
	if c.Change != nil && c.Change.Transport == session.CredentialCookie {
		siblingCookies = append(siblingCookies, c.Change.Cookie)
	}
	if c.CookieVerification != nil {
		siblingCookies = append(siblingCookies, c.CookieVerification.Cookie)
	}
	for _, policy := range siblingCookies {
		cookie, err := policy.DeletionAttributes()
		if err != nil || cookie.Name == attributes.Name {
			return identityhttp.Feature{}, identityhttp.ErrInvalidInput
		}
	}
	return newFeature(c, nil, featureProfile{signinCSRFCookie: &policy})
}

// NewFeatureWithMiddleware binds the trusted synchronous owner hooks to each
// selected operation. Hooks must handle the operation's distinct typed state;
// they cannot replace input or grant transaction authority. Returned selection
// is frozen; changing configuration pointers later cannot change its profile.
func NewFeatureWithMiddleware(c FeatureConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	return newFeature(c, middleware, featureProfile{})
}

// NewFeatureWithResetRequestCaptcha selects CAPTCHA-protected reset initiation
// alongside the other configured password operations. ResetRequest is required,
// and its same Service must implement password.CaptchaResetRequester. The token
// is borrowed only for the native call; provider verification and atomic reset
// effects remain native-owned. No ordinary reset fallback is permitted.
func NewFeatureWithResetRequestCaptcha(c FeatureConfig) (identityhttp.Feature, error) {
	if c.ResetRequest == nil || nilOwner(c.ResetRequest.Service) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	requester, ok := c.ResetRequest.Service.(password.CaptchaResetRequester)
	if !ok {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newFeature(c, nil, featureProfile{resetRequestCaptcha: requester})
}

// NewFeatureWithSigninCaptcha selects CAPTCHA-protected browser email password
// signin alongside the other configured operations. Signin is required and its
// same Service must implement SigninWithCaptcha(context.Context,
// password.SigninRequest, []byte) (password.SigninResult, error). The exact token
// bytes are borrowed for that call and cleared after the request. Provider
// verification and original-flow consumption remain native-owned; no ordinary
// signin fallback or other CAPTCHA profile is selected. Construction does no IO.
func NewFeatureWithSigninCaptcha(c FeatureConfig) (identityhttp.Feature, error) {
	if c.Signin == nil || nilOwner(c.Signin.Service) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	signin, ok := c.Signin.Service.(captchaSigninService)
	if !ok {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newFeature(c, nil, featureProfile{signinCaptcha: signin})
}

// NewFeatureWithSigninCaptchaAndLocalization selects CAPTCHA-protected browser
// email password signin with additive localized public errors. Signin and its
// same native CAPTCHA owner are required, as in NewFeatureWithSigninCaptcha.
// Only the final public error code selects parameter-free catalog text; status,
// machine metadata and fresh credential delivery are unchanged. Sibling
// operations acquire neither CAPTCHA nor localization. Construction performs
// no IO, copies catalogs and borrows native owners for the request lifetime.
func NewFeatureWithSigninCaptchaAndLocalization(c FeatureConfig, config SigninLocalizationConfig) (identityhttp.Feature, error) {
	if c.Signin == nil || nilOwner(c.Signin.Service) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	signin, ok := c.Signin.Service.(captchaSigninService)
	if !ok {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	localization, err := newSigninLocalization(config)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newFeature(c, nil, featureProfile{signinCaptcha: signin, signin: localization})
}

// NewFeatureWithSigninLocalization contributes the ordinary password feature
// with an additive localized public error message on email signin only.
// It requires signin to be selected and does not localize its siblings.
func NewFeatureWithSigninLocalization(c FeatureConfig, config SigninLocalizationConfig) (identityhttp.Feature, error) {
	if c.Signin == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	localization, err := newSigninLocalization(config)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newFeature(c, nil, featureProfile{signin: localization})
}

// NewFeatureWithSignupLocalization adds translated public error text only to
// selected required-verification email signup. Sibling operations are unchanged.
func NewFeatureWithSignupLocalization(c FeatureConfig, config SignupLocalizationConfig) (identityhttp.Feature, error) {
	if c.Signup == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	localization, err := newSignupLocalization(config)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newFeature(c, nil, featureProfile{signup: localization})
}

type featureProfile struct {
	signin              *signinLocalization
	signinCSRFCookie    *session.CSRFCookiePolicy
	signinCaptcha       captchaSigninService
	signup              *signupLocalization
	resetRequestCaptcha password.CaptchaResetRequester
}

func newFeature(c FeatureConfig, middleware []identityhttp.MiddlewareDescriptor, profile featureProfile) (identityhttp.Feature, error) {
	verificationProfiles := 0
	if c.BearerVerification != nil {
		verificationProfiles++
	}
	if c.BrowserDeviceBearerVerification != nil {
		verificationProfiles++
	}
	if c.CookieVerification != nil {
		verificationProfiles++
	}
	if (c.ResetComplete == nil && c.ResetRequest == nil && c.ResetInspect == nil && c.Signup == nil && c.Signin == nil && c.Change == nil && verificationProfiles == 0) || verificationProfiles > 1 {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var ops []identityhttp.OperationDescriptor
	if c.ResetInspect != nil {
		op, err := resetInspectOperation(*c.ResetInspect, middleware)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		ops = append(ops, op)
	}
	if c.ResetComplete != nil {
		op, err := resetCompleteOperation(*c.ResetComplete, middleware)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		// Combined reset declares its shared browser-cookie wire component on
		// request exactly once. Standalone completion retains that declaration.
		if c.ResetRequest != nil {
			op.Wire.SecuritySchemes = nil
		}
		ops = append(ops, op)
	}
	if c.ResetRequest != nil {
		op, err := resetRequestOperation(*c.ResetRequest, middleware, profile.resetRequestCaptcha)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		ops = append(ops, op)
	}
	if c.Signup != nil {
		op, err := signupOperationProfileLocalized(*c.Signup, middleware, false, profile.signup)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		ops = append(ops, op)
	}
	if c.Signin != nil {
		op, err := signinOperationProfileSelected(*c.Signin, middleware, emailSigninProfile, profile.signin, profile.signinCSRFCookie, profile.signinCaptcha)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		ops = append(ops, op)
	}
	if c.Change != nil {
		op, err := changeOperation(*c.Change, middleware)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		ops = append(ops, op)
	}
	if c.BearerVerification != nil {
		op, err := verificationOperation(*c.BearerVerification, middleware)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		ops = append(ops, op)
	}
	if c.BrowserDeviceBearerVerification != nil {
		op, err := deviceVerificationOperation(*c.BrowserDeviceBearerVerification, middleware)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		ops = append(ops, op)
	}
	if c.CookieVerification != nil {
		op, err := cookieVerificationOperation(*c.CookieVerification, middleware)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		ops = append(ops, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/password", Operations: ops})
}

// NewBearerVerificationFeature selects only strict bearer verification. Omission
// exposes neither its route nor metadata. Select NewFeature for verification
// alongside change under the same canonical owner.
func NewBearerVerificationFeature(c BearerVerificationConfig) (identityhttp.Feature, error) {
	return NewBearerVerificationFeatureWithMiddleware(c, nil)
}

// NewBearerVerificationFeatureWithMiddleware preserves the verification owner's
// typed bounded phases and original custody. No cookie profile is selected.
func NewBearerVerificationFeatureWithMiddleware(c BearerVerificationConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	return NewFeatureWithMiddleware(FeatureConfig{BearerVerification: &c}, middleware)
}

func verificationOperation(c BearerVerificationConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.OperationDescriptor, error) {
	h, err := NewBearerVerificationHandlerWithMiddleware(c, middleware)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/password", OperationID: "identity.password.verify", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = verificationWire(c, false)
	return op, nil
}

// NewChangeFeature selects only the real keyed password-change operation.
// Omit this contribution to expose neither route nor metadata. Construction
// validates and freezes the selected credential profile without native IO.
// It does not select verification, signin, registration, reset or recovery.
func NewChangeFeature(c ChangeConfig) (identityhttp.Feature, error) {
	return NewChangeFeatureWithMiddleware(c, nil)
}

// NewChangeFeatureWithMiddleware contributes the same typed owner phases and
// actual wire contract. Base HTTP does not import this optional integration.
// Borrowed owners and trusted hooks must outlive concurrent routed requests;
// hooks cannot replace frozen input or grant primary transaction authority.
func NewChangeFeatureWithMiddleware(c ChangeConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	return NewFeatureWithMiddleware(FeatureConfig{Change: &c}, middleware)
}

func changeOperation(c ChangeConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.OperationDescriptor, error) {
	h, err := NewChangeHandlerWithMiddleware(c, middleware)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
	if c.Transport == session.CredentialCookie {
		csrf = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/password", OperationID: "identity.password.change", Handler: h, CSRF: csrf, MaximumSerializedBytes: 16384})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = changeWire(c)
	return op, nil
}
