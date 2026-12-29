package postgres

import "github.com/faustbrian/go-identity/session"

// NewMFAPasswordTOTPCompletionEffectWithLastLoginMethod selects advisory totp
// observation in the original successful password/TOTP completion transaction.
// Install the existing LastLoginMethodMigrationSource and obtain explicit user
// consent before authentication. Zero or non-totp policy is invalid. The method
// and trusted time come only from recorded native completion; no challenge,
// failed factor, recovery query or replay records or renews an observation.
// Existing primary/factor/session authority, lock order and final fences remain
// mandatory, including after any wait on the original consent row.
func NewMFAPasswordTOTPCompletionEffectWithLastLoginMethod(c Config, p IdentifierAdmissionConfig, policy session.LastLoginMethodPolicy) (*MFATOTPCompletionEffect, error) {
	if !policy.Allows("totp") {
		return nil, session.ErrInvalidSessionCommand
	}
	effect, err := NewMFAPasswordTOTPCompletionEffect(c, p)
	if err != nil {
		return nil, err
	}
	effect.lastLogin, effect.lastLoginMethod = &policy, "totp"
	return effect, nil
}

// NewMFAPhonePasswordTOTPCompletionEffectWithLastLoginMethod is
// NewMFAPhonePasswordTOTPCompletionEffect that also records "totp" for the
// completed verified-phone password session, as the email/password TOTP
// completion does. The policy must allow "totp"; consent stays required.
func NewMFAPhonePasswordTOTPCompletionEffectWithLastLoginMethod(c Config, p IdentifierAdmissionConfig, policy session.LastLoginMethodPolicy) (*MFATOTPCompletionEffect, error) {
	effect, err := NewMFAPasswordTOTPCompletionEffectWithLastLoginMethod(c, p, policy)
	if err != nil {
		return nil, err
	}
	effect.phone = true
	return effect, nil
}

// NewMFAPasswordOTPCompletionEffectWithLastLoginMethod is
// NewMFAPasswordOTPCompletionEffect that also records advisory "otp"
// observation for the completed email/password session, in the original
// successful completion transaction, as the TOTP completion records "totp".
// The policy must allow "otp"; consent stays required. Only the recorded
// native OTP completion records; a challenge, failed code, recovery query or
// replay records or renews nothing.
func NewMFAPasswordOTPCompletionEffectWithLastLoginMethod(c Config, p IdentifierAdmissionConfig, policy session.LastLoginMethodPolicy) (*MFAOTPCompletionEffect, error) {
	if !policy.Allows("otp") {
		return nil, session.ErrInvalidSessionCommand
	}
	effect, err := NewMFAPasswordOTPCompletionEffect(c, p)
	if err != nil {
		return nil, err
	}
	effect.native.lastLogin, effect.native.lastLoginMethod = &policy, "otp"
	return effect, nil
}

// NewMFAPasswordSecurityKeyCompletionEffectWithLastLoginMethod is
// NewMFAPasswordSecurityKeyCompletionEffect that also records advisory
// "security-key" observation for the completed email/password session, under
// the same rules as NewMFAPasswordOTPCompletionEffectWithLastLoginMethod.
func NewMFAPasswordSecurityKeyCompletionEffectWithLastLoginMethod(c Config, p IdentifierAdmissionConfig, policy session.LastLoginMethodPolicy) (*MFASecurityKeyCompletionEffect, error) {
	if !policy.Allows("security-key") {
		return nil, session.ErrInvalidSessionCommand
	}
	effect, err := NewMFAPasswordSecurityKeyCompletionEffect(c, p)
	if err != nil {
		return nil, err
	}
	effect.native.lastLogin, effect.native.lastLoginMethod = &policy, "security-key"
	return effect, nil
}
