package reference

import (
	"slices"

	"github.com/faustbrian/go-identity/password"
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
