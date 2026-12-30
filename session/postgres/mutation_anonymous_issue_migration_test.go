package postgres

import "testing"

// Each anonymous issuance predecessor names its installed constraint and
// exactly the purposes it already admits, and each login-method flag adds
// its own purpose and, where it has one, its own constraint.
func TestAnonymousIssuanceHistoryIsExact(t *testing.T) {
	const (
		base         = "'identity.session.issue','identity.anonymous.signin'"
		otp          = ",'identity.otp.signin'"
		password     = ",'identity.password.signin'"
		signup       = ",'identity.password.signup'"
		magic        = ",'identity.magic-link.consume'"
		mfa          = ",'identity.mfa.totp-verify','identity.mfa.otp-verify','identity.mfa.recovery-use','identity.mfa.security-key-assert-verify'"
		verification = ",'identity.email.verification-signin'"
	)
	for name, tc := range map[string]struct {
		source               AnonymousSigninMigrationSource
		constraint, purposes string
	}{
		"base issuance":      {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterBaseIssuance}, "session_issuances_purpose_check", base},
		"after OTP":          {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterOTP}, "session_issuances_purpose_v2", base + otp},
		"after password":     {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterPassword}, "session_issuances_purpose_v3", base + otp + password},
		"after signup":       {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterSignup}, "session_issuances_purpose_v4", base + otp + password + signup},
		"after magic link":   {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterMagicLink}, "session_issuances_purpose_v5", base + otp + password + signup + magic},
		"after MFA":          {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterMFA}, "session_issuances_purpose_v6", base + otp + password + signup + magic + mfa},
		"after verification": {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterVerification}, "session_issuances_purpose_v7", base + otp + password + signup + magic + verification},
		"after verified MFA": {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterVerificationMFA}, "session_issuances_purpose_v8", base + otp + password + signup + magic + mfa + verification},
		"MFA signin":         {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterBaseIssuance, MFASignin: true}, "session_issuances_purpose_check", base + mfa},
		"username signin":    {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterBaseIssuance, UsernameSignin: true}, "session_issuances_purpose_username_v1", base + ",'identity.username.signin'"},
		"phone password":     {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterBaseIssuance, PhonePasswordSignin: true}, "session_issuances_purpose_phone_password_v1", base + ",'identity.phone.password-signin'"},
		"phone OTP":          {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterBaseIssuance, PhoneOTPSignin: true}, "session_issuances_purpose_phone_otp_v1", base + ",'identity.phone.signin'"},
		"every flag":         {AnonymousSigninMigrationSource{Predecessor: AnonymousAfterBaseIssuance, UsernameSignin: true, PhonePasswordSignin: true, PhoneOTPSignin: true}, "session_issuances_purpose_phone_otp_v1", base + ",'identity.username.signin','identity.phone.password-signin','identity.phone.signin'"},
	} {
		constraint, purposes := anonymousIssuanceHistory(tc.source)
		if constraint != tc.constraint || purposes != tc.purposes {
			t.Fatalf("%s: got %q %q, want %q %q", name, constraint, purposes, tc.constraint, tc.purposes)
		}
	}
}
