package passwordhttp

import (
	"fmt"
	"io"
	"log/slog"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// UsernameFeatureConfig explicitly selects username browser authentication.
// Its native owners must select the corresponding username profiles; these
// routes never relabel an email operation or enable unsupported MFA fallback.
// Nil operations expose neither routes nor metadata. Configuration is copied;
// borrowed services and trusted middleware must outlive concurrent requests.
type UsernameFeatureConfig struct {
	Signup    *SignupConfig
	Signin    *SigninConfig
	Available *UsernameAvailabilityConfig
	Rename    *UsernameRenameConfig
}

// NewUsernameFeature contributes only selected username-owned operations.
// Password and username contributions can coexist without aliasing routes,
// original actions, rate inputs or OpenAPI operation identities.
func NewUsernameFeature(c UsernameFeatureConfig) (identityhttp.Feature, error) {
	return NewUsernameFeatureWithMiddleware(c, nil)
}

// NewUsernameFeatureWithSigninCaptcha selects CAPTCHA admission only for the
// configured username signin. Signin is required and its same Service must
// implement SigninWithCaptcha(context.Context, password.SigninRequest, []byte)
// (password.SigninResult, error). Closed JSON additionally requires captchaToken,
// an exact 1..8192-byte UTF-8 string borrowed for the native call and cleared
// after the request. Provider verification and original-flow consumption remain
// native-owned; no ordinary signin fallback is selected. With MFAContinuation
// an enrolled account receives the challenge-only result, and completion asks
// for no CAPTCHA. Other configured username operations retain their original
// profiles.
// Construction performs no IO; borrowed owners must outlive concurrent requests.
func NewUsernameFeatureWithSigninCaptcha(c UsernameFeatureConfig) (identityhttp.Feature, error) {
	if c.Signin == nil || nilOwner(c.Signin.Service) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	signin, ok := c.Signin.Service.(captchaSigninService)
	if !ok {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newUsernameFeature(c, nil, signin, nil)
}

// NewUsernameFeatureWithSigninCSRFCookie additionally delivers the original
// session synchronizer in a separate browser-readable cookie on a fresh
// committed username password signin, as NewFeatureWithSigninCSRFCookie does
// for email signin. Signin is required. The cookie must be distinct from the
// signin's flow, device, session and optional last-login method cookies; it
// keeps the original Remember lifetime and never carries the session bearer.
// Other operations, response bodies and the X-CSRF-Token header are
// unchanged. Construction performs no IO.
func NewUsernameFeatureWithSigninCSRFCookie(c UsernameFeatureConfig, policy session.CSRFCookiePolicy) (identityhttp.Feature, error) {
	if c.Signin == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	if _, err := policy.DeletionAttributes(); err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newUsernameFeature(c, nil, nil, &policy)
}

// NewUsernameFeatureWithMiddleware freezes the selected typed owner phases.
// An invalid selected dependency returns no partial feature and performs no IO.
func NewUsernameFeatureWithMiddleware(c UsernameFeatureConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	return newUsernameFeature(c, middleware, nil, nil)
}

func newUsernameFeature(c UsernameFeatureConfig, middleware []identityhttp.MiddlewareDescriptor, signinCaptcha captchaSigninService, signinCSRFCookie *session.CSRFCookiePolicy) (identityhttp.Feature, error) {
	if c.Signup == nil && c.Signin == nil && c.Available == nil && c.Rename == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var operations []identityhttp.OperationDescriptor
	if c.Rename != nil {
		op, err := usernameRenameOperation(*c.Rename, middleware)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	if c.Available != nil {
		op, err := usernameAvailabilityOperation(*c.Available, middleware)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	if c.Signup != nil {
		op, err := signupOperationProfile(*c.Signup, middleware, true)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	if c.Signin != nil {
		op, err := signinOperationProfileSelected(*c.Signin, middleware, usernameSigninProfile, nil, signinCSRFCookie, signinCaptcha)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/username", Operations: operations})
}

// Format redacts borrowed authentication configuration.
func (UsernameFeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordhttp.UsernameFeatureConfig(redacted)")
}

// MarshalJSON refuses implicit runtime configuration export.
func (UsernameFeatureConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// MarshalText refuses implicit runtime configuration export.
func (UsernameFeatureConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// LogValue omits borrowed authentication owners.
func (UsernameFeatureConfig) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.UsernameFeatureConfig(redacted)")
}
