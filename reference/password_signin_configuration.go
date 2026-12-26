package reference

import (
	"fmt"
	"io"
	"slices"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// PasswordSigninConfiguration opts into the native password-login owner without
// enabling HTTP. Native supplies password policy, keys and exact original-flow
// bindings. Native.Risk.Evaluation must be zero: this graph injects its counted
// evaluator. Native policies must match the selected graph's authorization and
// revision. The current profile requires OTP's selected consuming session base;
// this reuses storage, not OTP authentication or its original flow action.
// Inputs and borrowed callbacks must remain immutable/concurrency-safe during
// construction. The native owner freezes retained keys and closes no borrowed IO.
type PasswordSigninConfiguration struct {
	Native passwordpg.SigninConfig
	// PreAuth optionally selects the native original password-flow issuer.
	// It does not enable HTTP. The selected key index comes from Native.FlowKeys,
	// so initiation cannot introduce a second independently configured key set.
	PreAuth *PasswordPreAuthConfiguration
	// MFA opts into password-first continuations using the native issuer and
	// encrypted child custody. Nil preserves the existing single-factor profile.
	MFA *passwordpg.MFAChallengeConfig
	// TOTP selects the graph-owned second-factor completion pipeline, not HTTP.
	// MFA must be selected too; a magic-link request owner is not required.
	TOTP *PasswordTOTPConfiguration
	// TrustedDevice independently selects issuance during the exact password
	// and TOTP completion. It does not enable device use or a new HTTP route.
	TrustedDevice *PasswordTOTPTrustedDeviceConfiguration
	// TrustedDeviceUse separately selects direct-Go remembered-device use for
	// the original password continuation. It does not expose an HTTP route.
	TrustedDeviceUse *PasswordTrustedDeviceUseConfiguration
	// Recovery selects password-origin recovery completion, independently of
	// TOTP completion or HTTP. MFA must also be selected.
	Recovery *PasswordRecoveryConfiguration
	// OTP independently selects native secondary OTP send/completion, not HTTP.
	// MFA must explicitly allow otp; the graph supplies all native owners.
	OTP *PasswordOTPConfiguration
}

func composePasswordSignin(c StoreConfiguration, d ReferenceDependencies, evaluator risk.Evaluator) (*passwordpg.SigninService, error) {
	return composePasswordSigninOwner(c, d, evaluator, false, nil)
}

func composePasswordSigninOwner(c StoreConfiguration, d ReferenceDependencies, evaluator risk.Evaluator, username bool, captcha *passwordpg.SigninCaptchaConfig) (*passwordpg.SigninService, error) {
	if c.PasswordSignin == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_password_signin"}
	if c.OTP == nil || d.PostgreSQL == nil {
		return nil, invalid
	}
	n, o := c.PasswordSignin.Native, c.OTP
	if n.Risk.Evaluation != (risk.Evaluator{}) || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || o.Signin != nil && n.Session.Schema != o.Signin.Session.Schema || n.Profile.GlobalAuthorityID != o.Store.GlobalAuthorityID || n.Profile.PolicyNamespace != o.Store.UserPolicyNamespace || n.Repository.MaximumDuration > o.Timeout || n.Session.MaximumDuration > o.Timeout || n.Coordinator.MaximumDuration > o.Timeout {
		return nil, invalid
	}
	for _, policy := range []*kernel.CommandQueryPolicy{n.Coordinator.QueryPolicy, n.Coordinator.AdmissionPolicy} {
		if policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(policy.Authorization, o.RequestKeys.Policy.Authorization) {
			return nil, invalid
		}
	}
	n.Risk.Evaluation = evaluator
	n.Coordinator.EraseAbortedPasswordPreparations = c.eraseAbortedPasswordPreparations()
	n.Coordinator.RetainResetCompletionDeclarations = c.retainResetCompletionDeclarations()
	if err := validatePasswordSigninSecurityKeySelection(c); err != nil {
		return nil, err
	}
	if captcha != nil {
		// A CAPTCHA-verified attempt for an enrolled account continues to the
		// selected MFA challenge, which consumes the CAPTCHA use.
		m := c.PasswordSignin.MFA
		if m != nil && slices.Contains(m.AllowedMethods, "otp") != (c.PasswordSignin.OTP != nil) {
			return nil, invalid
		}
		method, recorded := identifierPasswordLastLogin(c)
		if username {
			if c.Username == nil || !c.Username.Signin || (c.Username.TOTP != nil) != (m != nil) {
				return nil, invalidUsernameSigninCaptcha()
			}
			switch {
			case recorded && m != nil:
				return passwordpg.NewUsernameMFASigninServiceWithCaptchaAndLastLoginMethod(d.PostgreSQL, n, *m, *captcha, *c.Session.LastLoginMethod, method)
			case recorded:
				return passwordpg.NewUsernameSigninServiceWithCaptchaAndLastLoginMethod(d.PostgreSQL, n, *captcha, *c.Session.LastLoginMethod, method)
			case m != nil:
				return passwordpg.NewUsernameMFASigninServiceWithCaptcha(d.PostgreSQL, n, *m, *captcha)
			}
			return passwordpg.NewUsernameSigninServiceWithCaptcha(d.PostgreSQL, n, *captcha)
		}
		if n.Phone != nil {
			if c.PhoneSignin == nil || (c.PhoneSignin.TOTP != nil) != (m != nil) {
				return nil, invalidPhoneSigninCaptcha()
			}
			switch {
			case recorded && m != nil:
				return passwordpg.NewPhoneMFASigninServiceWithCaptchaAndLastLoginMethod(d.PostgreSQL, n, *m, *captcha, *c.Session.LastLoginMethod, method)
			case recorded:
				return passwordpg.NewPhoneSigninServiceWithCaptchaAndLastLoginMethod(d.PostgreSQL, n, *captcha, *c.Session.LastLoginMethod, method)
			case m != nil:
				return passwordpg.NewPhoneMFASigninServiceWithCaptcha(d.PostgreSQL, n, *m, *captcha)
			}
			return passwordpg.NewPhoneSigninServiceWithCaptcha(d.PostgreSQL, n, *captcha)
		}
		if err := validatePasswordSigninCaptchaSelection(c); err != nil {
			return nil, err
		}
		if (c.PasswordSignin.TOTP != nil || c.PasswordSignin.Recovery != nil || c.PasswordSignin.OTP != nil) && m == nil {
			return nil, invalid
		}
		// Last-login recording follows the same selection rules as without
		// CAPTCHA: durable history, and with MFA only the TOTP profile.
		if c.Session != nil && c.Session.LastLoginMethod != nil {
			if !c.Session.LastLoginMethodHistory {
				return nil, invalid
			}
			if m != nil {
				if !passwordTOTPLastLoginSelected(c) {
					return nil, invalid
				}
				return passwordpg.NewMFASigninServiceWithCaptchaAndLastLoginMethod(d.PostgreSQL, n, *m, *captcha, *c.Session.LastLoginMethod)
			}
			return passwordpg.NewSigninServiceWithCaptchaAndLastLoginMethod(d.PostgreSQL, n, *captcha, *c.Session.LastLoginMethod)
		}
		if m != nil {
			return passwordpg.NewMFASigninServiceWithCaptcha(d.PostgreSQL, n, *m, *captcha)
		}
		return passwordpg.NewSigninServiceWithCaptcha(d.PostgreSQL, n, *captcha)
	}
	if (c.PasswordSignin.TOTP != nil || c.PasswordSignin.Recovery != nil || c.PasswordSignin.OTP != nil) && c.PasswordSignin.MFA == nil {
		return nil, invalid
	}
	if method, ok := identifierPasswordLastLogin(c); ok {
		// Username and verified-phone owners record their own method; with
		// MFA the TOTP completion records "totp".
		m := c.PasswordSignin.MFA
		switch {
		case username && m != nil:
			return passwordpg.NewUsernameMFASigninServiceWithLastLoginMethod(d.PostgreSQL, n, *m, *c.Session.LastLoginMethod, method)
		case username:
			return passwordpg.NewUsernameSigninServiceWithLastLoginMethod(d.PostgreSQL, n, *c.Session.LastLoginMethod, method)
		case m != nil:
			return passwordpg.NewPhoneMFASigninServiceWithLastLoginMethod(d.PostgreSQL, n, *m, *c.Session.LastLoginMethod, method)
		default:
			return passwordpg.NewPhoneSigninServiceWithLastLoginMethod(d.PostgreSQL, n, *c.Session.LastLoginMethod, method)
		}
	}
	if !username && n.Phone == nil && c.Session != nil && c.Session.LastLoginMethod != nil {
		if !c.Session.LastLoginMethodHistory {
			return nil, invalid
		}
		if c.PasswordSignin.MFA != nil {
			if !passwordTOTPLastLoginSelected(c) {
				return nil, invalid
			}
			return passwordpg.NewMFASigninServiceWithLastLoginMethod(d.PostgreSQL, n, *c.PasswordSignin.MFA, *c.Session.LastLoginMethod)
		}
		return passwordpg.NewSigninServiceWithLastLoginMethod(d.PostgreSQL, n, *c.Session.LastLoginMethod)
	}
	if c.PasswordSignin.MFA != nil {
		if slices.Contains(c.PasswordSignin.MFA.AllowedMethods, "otp") != (c.PasswordSignin.OTP != nil) {
			return nil, invalid
		}
		if username {
			return passwordpg.NewUsernameMFASigninService(d.PostgreSQL, n, *c.PasswordSignin.MFA)
		}
		if n.Phone != nil {
			return passwordpg.NewPhoneMFASigninService(d.PostgreSQL, n, *c.PasswordSignin.MFA)
		}
		return passwordpg.NewMFASigninService(d.PostgreSQL, n, *c.PasswordSignin.MFA)
	}
	return passwordpg.NewSigninService(d.PostgreSQL, n)
}

// Format redacts secret-bearing native configuration for all formatting verbs.
func (PasswordSigninConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.PasswordSigninConfiguration(redacted)")
}

// MarshalJSON denies implicit export of configuration custody.
func (PasswordSigninConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText denies implicit text/map-key export of configuration custody.
func (PasswordSigninConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// validatePasswordSigninSecurityKeySelection refuses a password sign-in that
// offers "security-key" without security-key storage, assertion options and
// completion: the offer could never be completed with a key.
func validatePasswordSigninSecurityKeySelection(c StoreConfiguration) error {
	if c.PasswordSignin != nil && c.PasswordSignin.MFA != nil && slices.Contains(c.PasswordSignin.MFA.AllowedMethods, "security-key") && (c.SecurityKeys == nil || c.SecurityKeys.Assertion == nil || c.SecurityKeys.Completion == nil) {
		return identity.InvalidInputError{Field: "reference_password_signin_security_key"}
	}
	return nil
}
