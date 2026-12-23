package otphttp

import "net/http"

// NewPhoneSigninSendHandlerWithLocalization selects additive public phone Send
// error messages and Content-Language using the parameter-free
// identity.otp.send.<code> catalog contract in SendLocalizationConfig. Only the
// existing bounded Accept-Language policy participates. Canonical number, flow
// and native/provider diagnostics never become message parameters.
//
// Success, status, machine code, command outcome, rate admission and original
// phone custody retain their existing semantics. This constructor selects no
// SMS template, delivery locale, consuming signin, recovery or feature metadata.
// Existing phone constructors and combined features remain unlocalized. Owners
// are validated and catalogs frozen without native IO. Subsequent middleware
// rebinding retains the original typed pipeline and credential-response guard.
func NewPhoneSigninSendHandlerWithLocalization(c PhoneSigninSendConfig, config SendLocalizationConfig) (http.Handler, error) {
	localization, err := newSendLocalization(config, false)
	if err != nil {
		return nil, err
	}
	return newPhoneSigninSendHandler(c, nil, localization)
}
