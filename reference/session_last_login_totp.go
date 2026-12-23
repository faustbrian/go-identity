package reference

import (
	"slices"

	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// Both successful ordinary fallback and actual TOTP completion need their
// original writers. Other factor/origin or remembered-device paths remain
// closed rather than silently omitting their durable observation.
func passwordTOTPLastLoginSelected(c StoreConfiguration) bool {
	p := c.PasswordSignin
	return c.Session != nil && c.Session.LastLoginMethodHistory && c.Session.LastLoginMethod != nil &&
		c.Session.LastLoginMethod.Allows("password") && c.Session.LastLoginMethod.Allows("totp") &&
		p != nil && p.MFA != nil && p.TOTP != nil && p.OTP == nil && p.Recovery == nil &&
		p.TrustedDevice == nil && p.TrustedDeviceUse == nil &&
		p.Native.Transport == password.CookieSignin && p.Native.Username == nil && p.Native.Phone == nil &&
		(len(p.MFA.AllowedMethods) == 0 || slices.Equal(p.MFA.AllowedMethods, []string{"totp"}))
}

// EmailOTPLoginMethod is the durable last-login method ID the graph records
// for a successful email OTP signin.
const EmailOTPLoginMethod session.LoginMethodID = "email-otp"

// emailOTPLastLoginSelected reports that durable history records email OTP
// signins: the policy allows the method and the OTP signin issues into the
// same session store that holds the observations.
func emailOTPLastLoginSelected(c StoreConfiguration) bool {
	return c.Session != nil && c.Session.LastLoginMethodHistory && c.Session.LastLoginMethod != nil &&
		c.Session.LastLoginMethod.Allows(EmailOTPLoginMethod) && c.OTP != nil && c.OTP.Signin != nil &&
		c.OTP.Signin.Session.Schema == c.Session.Native.Execution.Repository.Schema
}

// lastLoginMethodsRecorded refuses a durable policy that names a method no
// wired signin records, so no configured method is silently never recorded.
func lastLoginMethodsRecorded(c StoreConfiguration) bool {
	for _, method := range c.Session.LastLoginMethod.Methods() {
		switch {
		case method == "password":
		case method == "totp" && passwordTOTPLastLoginSelected(c):
		case method == EmailOTPLoginMethod && emailOTPLastLoginSelected(c):
		default:
			return false
		}
	}
	return true
}
