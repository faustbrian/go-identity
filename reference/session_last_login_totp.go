package reference

import (
	"slices"

	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// passwordMFALastLoginSelected reports that durable history records every
// completion of the email/password MFA graph: ordinary fallback records
// password and each allowed factor (TOTP, OTP or a security key) records its
// own method through its completion writer, which must be composed and allowed
// by the policy. A remembered-device sign-in records its primary method
// through the device completion. Recovery codes and other factor/origin paths
// have no writer and stay closed rather than silently omitting their durable
// observation.
func passwordMFALastLoginSelected(c StoreConfiguration) bool {
	p := c.PasswordSignin
	if c.Session == nil || !c.Session.LastLoginMethodHistory || c.Session.LastLoginMethod == nil || !c.Session.LastLoginMethod.Allows("password") ||
		p == nil || p.MFA == nil || p.Recovery != nil ||
		p.Native.Transport != password.CookieSignin || p.Native.Username != nil || p.Native.Phone != nil {
		return false
	}
	for _, method := range passwordMFAMethods(p) {
		if !c.Session.LastLoginMethod.Allows(session.LoginMethodID(method)) {
			return false
		}
		switch method {
		case "totp":
			if p.TOTP == nil {
				return false
			}
		case "otp":
			if p.OTP == nil {
				return false
			}
		case "security-key":
			if c.SecurityKeys == nil || c.SecurityKeys.Assertion == nil || c.SecurityKeys.Completion == nil {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// passwordMFAMethods is the password MFA challenge's allowed methods; none
// selected means TOTP.
func passwordMFAMethods(p *PasswordSigninConfiguration) []string {
	if len(p.MFA.AllowedMethods) == 0 {
		return []string{"totp"}
	}
	return p.MFA.AllowedMethods
}

// passwordMFALastLoginRecords reports that the selected email/password MFA
// graph records method through its completion writer.
func passwordMFALastLoginRecords(c StoreConfiguration, method string) bool {
	return passwordMFALastLoginSelected(c) && slices.Contains(passwordMFAMethods(c.PasswordSignin), method)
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

// PhoneOTPLoginMethod is the durable last-login method ID the graph records
// for a successful phone OTP signin.
const PhoneOTPLoginMethod session.LoginMethodID = "phone-otp"

// phoneOTPLastLoginSelected reports that durable history records phone OTP
// signins: the phone signin issues into the observations' session store. The
// TOTP challenge profile is not selected: its enrolled recipients complete in
// the MFA owner, which records no phone method.
func phoneOTPLastLoginSelected(c StoreConfiguration) bool {
	return c.Session != nil && c.Session.LastLoginMethodHistory && c.Session.LastLoginMethod != nil &&
		c.Session.LastLoginMethod.Allows(PhoneOTPLoginMethod) && c.PhoneOTPSignin != nil && c.PhoneOTPSignin.TOTP == nil &&
		c.OTP != nil && c.OTP.Signin != nil && c.OTP.Signin.Session.Schema == c.Session.Native.Execution.Repository.Schema
}

// PasskeyLoginMethod is the durable last-login method ID the graph records
// for a successful passkey signin.
const PasskeyLoginMethod session.LoginMethodID = "passkey"

// passkeyLastLoginSelected reports that durable history records passkey
// signins. The passkey signin always issues into the observations' session
// store. A TOTP challenge profile is not selected: its sessions complete in
// the MFA owner, which records no passkey method.
func passkeyLastLoginSelected(c StoreConfiguration) bool {
	return c.Session != nil && c.Session.LastLoginMethodHistory && c.Session.LastLoginMethod != nil &&
		c.Session.LastLoginMethod.Allows(PasskeyLoginMethod) && c.Passkey != nil && c.Passkey.TOTP == nil
}

// MagicLinkLoginMethod is the durable last-login method ID the graph records
// for a successful magic-link signin.
const MagicLinkLoginMethod session.LoginMethodID = "magic-link"

// magicLinkLastLoginSelected reports that durable history records magic-link
// signins: the consumer issues into the observations' session store. An MFA
// challenge consumer is not selected: its enrolled accounts complete in the
// MFA owner, which records no magic-link method.
func magicLinkLastLoginSelected(c StoreConfiguration) bool {
	return c.Session != nil && c.Session.LastLoginMethodHistory && c.Session.LastLoginMethod != nil &&
		c.Session.LastLoginMethod.Allows(MagicLinkLoginMethod) && c.MagicLink != nil && c.MagicLink.Consume != nil &&
		c.MagicLink.Consume.MFA == nil && c.MagicLink.Request.Session.Schema == c.Session.Native.Execution.Repository.Schema
}

// lastLoginMethodsRecorded refuses a durable policy that names a method no
// wired signin records, so no configured method is silently never recorded.
func lastLoginMethodsRecorded(c StoreConfiguration) bool {
	for _, method := range c.Session.LastLoginMethod.Methods() {
		switch {
		case method == "password":
		case method == "totp" && (passwordMFALastLoginRecords(c, "totp") || identifierTOTPLastLoginRecorded(c)):
		case (method == "otp" || method == "security-key") && passwordMFALastLoginRecords(c, string(method)):
		case method == EmailOTPLoginMethod && emailOTPLastLoginSelected(c):
		case method == PhoneOTPLoginMethod && phoneOTPLastLoginSelected(c):
		case method == PasskeyLoginMethod && passkeyLastLoginSelected(c):
		case method == MagicLinkLoginMethod && magicLinkLastLoginSelected(c):
		case method == UsernameLoginMethod && c.Username != nil && c.Username.Signin:
		case method == PhonePasswordLoginMethod && c.PhoneSignin != nil:
		case providerLastLoginRecorded(c, method):
		default:
			return false
		}
	}
	return true
}

// UsernameLoginMethod is the durable last-login method ID the graph records
// for a successful username/password signin.
const UsernameLoginMethod session.LoginMethodID = "username"

// PhonePasswordLoginMethod is the durable last-login method ID the graph
// records for a successful verified-phone/password signin.
const PhonePasswordLoginMethod session.LoginMethodID = "phone-password"

// identifierPasswordLastLogin reports the method a username or verified-phone
// password owner records under durable history, for a selected profile whose
// Native.Username or Native.Phone names it. False means the owner records no
// method: the policy does not allow it.
func identifierPasswordLastLogin(c StoreConfiguration) (session.LoginMethodID, bool) {
	p := c.PasswordSignin
	if c.Session == nil || !c.Session.LastLoginMethodHistory || c.Session.LastLoginMethod == nil || p == nil || p.Native.Transport != password.CookieSignin {
		return "", false
	}
	method := PhonePasswordLoginMethod
	switch {
	case p.Native.Username != nil && p.Native.Phone == nil:
		method = UsernameLoginMethod
	case p.Native.Phone != nil && p.Native.Username == nil:
	default:
		return "", false
	}
	return method, c.Session.LastLoginMethod.Allows(method)
}

// identifierPasswordTOTPLastLoginSelected reports that a username or phone
// TOTP completion records "totp": the owner records its own method and the
// TOTP-only challenge profile is selected, as for email/password.
func identifierPasswordTOTPLastLoginSelected(c StoreConfiguration) bool {
	p := c.PasswordSignin
	_, ok := identifierPasswordLastLogin(c)
	return ok && c.Session.LastLoginMethod.Allows("totp") && p.MFA != nil && p.TOTP != nil && p.OTP == nil && p.Recovery == nil &&
		(len(p.MFA.AllowedMethods) == 0 || slices.Equal(p.MFA.AllowedMethods, []string{"totp"}))
}

// identifierTOTPLastLoginRecorded reports that a selected username or phone
// TOTP completion records "totp": its owner records its own method, so the
// completion composes with the "totp" observation. Each owner still proves
// identifierPasswordTOTPLastLoginSelected on its own profile, refusing the
// graph when its challenge profile cannot record the method.
func identifierTOTPLastLoginRecorded(c StoreConfiguration) bool {
	if c.Session == nil || !c.Session.LastLoginMethodHistory || c.Session.LastLoginMethod == nil {
		return false
	}
	policy := c.Session.LastLoginMethod
	username := c.Username != nil && c.Username.Signin && c.Username.TOTP != nil && policy.Allows(UsernameLoginMethod)
	phone := c.PhoneSignin != nil && c.PhoneSignin.TOTP != nil && policy.Allows(PhonePasswordLoginMethod)
	return policy.Allows("totp") && (username || phone)
}

// passwordTOTPPreferencesSelected reports that the preference owner must
// accept current password/TOTP browser sessions: the email, username or
// phone TOTP completion records into the same history.
func passwordTOTPPreferencesSelected(c StoreConfiguration) bool {
	return passwordMFALastLoginSelected(c) || identifierTOTPLastLoginRecorded(c)
}
