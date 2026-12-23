package otphttp

import (
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewPhoneSigninHandlerWithLocalization selects additive public error text for
// the original phone SMS-code consuming handler. It reuses the parameter-free
// identity.otp.signin.<code> catalog contract and bounded Accept-Language policy
// of SigninLocalizationConfig. Only the final public classification is rendered;
// native errors, phone, code and recovery data never select message content.
// Machine outcome, credential custody and default constructors are unchanged.
func NewPhoneSigninHandlerWithLocalization(c SigninConfig, config SigninLocalizationConfig) (http.Handler, error) {
	localization, err := newSigninLocalization(config)
	if err != nil {
		return nil, err
	}
	return newSigninHandlerSelected(c, nil, true, localization)
}

// NewPhoneSigninFeatureWithLocalization selects the existing combined phone
// profile with localized consuming-signin public errors and matching OpenAPI.
// Send, successful signin, historical recovery and SMS delivery are unchanged.
// Catalogs are frozen without native IO. Existing constructors remain machine-
// only, and omission exposes no routes or localization metadata.
func NewPhoneSigninFeatureWithLocalization(send PhoneSigninSendConfig, signin SigninConfig, recovery SigninRecoveryConfig, config SigninLocalizationConfig) (identityhttp.Feature, error) {
	return NewPhoneSigninFeatureWithLocalizationAndMiddleware(send, signin, recovery, config, nil)
}

// NewPhoneSigninFeatureWithLocalizationAndMiddleware retains each operation's
// real typed phases and guarded response through subsequent router rebinding.
// Middleware cannot replace original flow authority or deliver credentials.
func NewPhoneSigninFeatureWithLocalizationAndMiddleware(send PhoneSigninSendConfig, signin SigninConfig, recovery SigninRecoveryConfig, config SigninLocalizationConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	localization, err := newSigninLocalization(config)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	start, err := NewPhoneSigninSendHandlerWithMiddleware(send, m)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newPhoneSigninFeature(signin, recovery, m, start, false, localization)
}

// NewPhoneSigninFeatureWithSendAndSigninLocalization selects independent public
// Send and consuming-signin translations on the same three phone operations.
// Neither selection overrides the other. Success, recovery, SMS delivery and
// credential authority retain their original semantics.
func NewPhoneSigninFeatureWithSendAndSigninLocalization(send PhoneSigninSendConfig, signin SigninConfig, recovery SigninRecoveryConfig, sendConfig SendLocalizationConfig, signinConfig SigninLocalizationConfig) (identityhttp.Feature, error) {
	return NewPhoneSigninFeatureWithSendAndSigninLocalizationAndMiddleware(send, signin, recovery, sendConfig, signinConfig, nil)
}

// NewPhoneSigninFeatureWithSendAndSigninLocalizationAndMiddleware preserves both
// localized projections and each real typed pipeline through router rebinding.
// Invalid catalogs or native configuration return no partial feature.
func NewPhoneSigninFeatureWithSendAndSigninLocalizationAndMiddleware(send PhoneSigninSendConfig, signin SigninConfig, recovery SigninRecoveryConfig, sendConfig SendLocalizationConfig, signinConfig SigninLocalizationConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	sendLocalization, err := newSendLocalization(sendConfig, false)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	signinLocalization, err := newSigninLocalization(signinConfig)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	start, err := newPhoneSigninSendHandler(send, m, sendLocalization)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newPhoneSigninFeature(signin, recovery, m, start, true, signinLocalization)
}
