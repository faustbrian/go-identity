package mfahttp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// FeatureConfig selects only explicitly configured native MFA operations.
// Omit the feature from composition to expose no routes or metadata. Empty
// selection denies; construction invokes no native service or global registry.
type FeatureConfig struct {
	// AdminMFARecoveryIssue independently selects native administrative issuance
	// after a committed reset and separately captured independent approval.
	// Omission exposes no administrative recovery route or metadata.
	AdminMFARecoveryIssue *AdminMFARecoveryIssueConfig
	// AdminMFAReset independently selects the native administrative reset of
	// a target's MFA factors after a separately captured approval.
	AdminMFAReset *AdminMFAResetConfig
	// List exposes only authenticated safe metadata, independently of mutations.
	List *ListConfig
	// FactorUpdate independently selects authenticated native TOTP management
	// and, with FactorUpdateConfig.SecurityKeys, security-key removal.
	FactorUpdate *FactorUpdateConfig
	// Disable separately selects exact disable-purpose native mutation.
	Disable *DisableConfig
	// TrustedDeviceRevoke independently selects one/all self-revocation.
	TrustedDeviceRevoke *TrustedDeviceRevokeConfig
	// RecoveryUse exposes only the explicitly selected original-primary owner.
	RecoveryUse *RecoveryUseConfig
	// OAuthRecoveryUse selects only the recovery-code completion of an
	// original identity/oauth signin that required MFA, under singleton
	// X-MFA-Variant: oauth beside any RecoveryUse arm. It never becomes a
	// default or accepts another primary's provenance.
	OAuthRecoveryUse *RecoveryUseConfig
	// OTPVerify independently selects native password-origin secondary OTP login.
	// Its original-send owner restores factor selection; no TOTP fallback exists.
	OTPVerify *OTPVerifyConfig
	// OTPSend independently selects keyed secondary-OTP login sending.
	OTPSend *OTPSendConfig
	// OAuthOTPVerify and OAuthOTPSend select only the secondary-OTP completion
	// of an original identity/oauth signin that required MFA, under singleton
	// X-MFA-Variant: oauth beside any password-origin login arm. Their services
	// authenticate the OAuth signin's continuation and browser; they never
	// become a default or accept password provenance.
	OAuthOTPVerify *OTPVerifyConfig
	OAuthOTPSend   *OTPSendConfig
	// OTPActiveStepUp selects the authenticated X-MFA-Variant: step-up arms
	// of the OTP send and verify routes, beside any login arm.
	OTPActiveStepUp *OTPActiveStepUpConfig
	// RecoveryRegenerate explicitly selects fresh-factor whole-set replacement.
	RecoveryRegenerate *RecoveryRegenerateConfig
	TOTPVerify         *TOTPVerifyConfig
	// PasswordTOTPVerify selects the password-origin native owner explicitly.
	// With both login owners, singleton X-MFA-Variant: password selects it;
	// otherwise it is the selected default. Selection is never fallback after denial.
	PasswordTOTPVerify *TOTPVerifyConfig
	// VerificationTOTPVerify selects only the native registration-verification
	// email-possession owner. Singleton X-MFA-Variant: verification is always
	// required, including when selected alone; no login fallback is introduced.
	VerificationTOTPVerify *TOTPVerifyConfig
	// UsernameTOTPVerify selects the actual username/password-origin owner.
	// Singleton X-MFA-Variant: username is always required, even when selected
	// alone. It never becomes the default or a fallback for another primary.
	UsernameTOTPVerify *TOTPVerifyConfig
	// PasskeyTOTPVerify selects only original passkey/TOTP completion. Singleton
	// X-MFA-Variant: passkey is always required, even when selected alone.
	// It never becomes a default or a fallback after another primary fails.
	PasskeyTOTPVerify *TOTPVerifyConfig
	// PhoneOTPTOTPVerify selects only original phone SMS-code plus TOTP
	// completion. Singleton X-MFA-Variant: phone-otp is always required. It
	// never becomes a default or a fallback after another primary fails.
	PhoneOTPTOTPVerify *TOTPVerifyConfig
	// PhonePasswordTOTPVerify selects only verified-phone/password plus TOTP
	// completion. Singleton X-MFA-Variant: phone-password is always required.
	// It never becomes a default or a fallback after another primary fails.
	PhonePasswordTOTPVerify *TOTPVerifyConfig
	// OAuthTOTPVerify selects only original identity/oauth signin plus TOTP
	// completion. Singleton X-MFA-Variant: oauth is always required. It never
	// becomes a default or a fallback after another primary fails.
	OAuthTOTPVerify *TOTPVerifyConfig
	Enable          *EnableConfig
	// SecurityKeyOptions independently selects security-key second-factor
	// registration options. It shares the Enable session cookie scheme.
	SecurityKeyOptions *SecurityKeyOptionsConfig
	// SecurityKeyVerify independently selects security-key registration
	// verify on the same enrollment session scheme.
	SecurityKeyVerify *SecurityKeyVerifyConfig
	// SecurityKeyAssertOptions independently selects security-key assertion
	// options for password-origin MFA continuations.
	SecurityKeyAssertOptions *SecurityKeyAssertOptionsConfig
	// SecurityKeyAssertVerify independently selects security-key login
	// completion for password-origin MFA continuations.
	SecurityKeyAssertVerify *SecurityKeyAssertVerifyConfig
	// SecurityKeyStepUp selects the authenticated X-MFA-Variant: step-up
	// arms of the security-key assertion options and verify routes, beside
	// any login arm: organization owner action proofs from the account's
	// confirmed security key.
	SecurityKeyStepUp      *SecurityKeyStepUpConfig
	URI                    *URIConfig
	EnrollmentConfirmation *EnrollmentConfirmationConfig
	// ActiveStepUp selects only the explicit authenticated step-up verify arm.
	ActiveStepUp *ActiveStepUpConfig
}

// NewFeature contributes the selected owned handler and closed wire contract.
func NewFeature(c FeatureConfig) (identityhttp.Feature, error) {
	return NewFeatureWithMiddleware(c, nil)
}

// NewFeatureWithMiddleware binds hooks to actual owned phases without granting
// credential output ownership or returning a partial feature on failure.
func NewFeatureWithMiddleware(c FeatureConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if c.AdminMFARecoveryIssue == nil && c.OAuthRecoveryUse == nil && c.AdminMFAReset == nil && c.TrustedDeviceRevoke == nil && c.Disable == nil && c.FactorUpdate == nil && c.List == nil && c.TOTPVerify == nil && c.PasswordTOTPVerify == nil && c.VerificationTOTPVerify == nil && c.UsernameTOTPVerify == nil && c.PasskeyTOTPVerify == nil && c.PhoneOTPTOTPVerify == nil && c.PhonePasswordTOTPVerify == nil && c.OAuthTOTPVerify == nil && c.Enable == nil && c.SecurityKeyOptions == nil && c.SecurityKeyVerify == nil && c.SecurityKeyAssertOptions == nil && c.SecurityKeyAssertVerify == nil && c.SecurityKeyStepUp == nil && c.URI == nil && c.EnrollmentConfirmation == nil && c.ActiveStepUp == nil && c.RecoveryUse == nil && c.RecoveryRegenerate == nil && c.OTPVerify == nil && c.OTPSend == nil && c.OAuthOTPVerify == nil && c.OAuthOTPSend == nil && c.OTPActiveStepUp == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var operations []identityhttp.OperationDescriptor
	if c.AdminMFARecoveryIssue != nil {
		h, err := NewAdminMFARecoveryIssueHandlerWithMiddleware(*c.AdminMFARecoveryIssue, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.admin.mfa-recovery-issue", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = adminRecoveryIssueWire(*c.AdminMFARecoveryIssue)
		operations = append(operations, op)
	}
	if c.AdminMFAReset != nil {
		h, err := NewAdminMFAResetHandlerWithMiddleware(*c.AdminMFAReset, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: adminMFAResetOperation, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = adminMFAResetWire(*c.AdminMFAReset)
		operations = append(operations, op)
	}
	for _, verify := range []bool{false, true} {
		login, oauth := c.OTPSend != nil, c.OAuthOTPSend != nil
		if verify {
			login, oauth = c.OTPVerify != nil, c.OAuthOTPVerify != nil
		}
		if !login && !oauth && c.OTPActiveStepUp == nil {
			continue
		}
		h := &stepUpDispatch{}
		policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
		var wire *identityhttp.WireOperation
		var err error
		operation := "identity.mfa.otp-send"
		if verify {
			operation = "identity.mfa.otp-verify"
		}
		if login {
			if verify {
				h.login, err = NewOTPVerifyHandlerWithMiddleware(*c.OTPVerify, m)
				wire = otpWire(*c.OTPVerify)
			} else {
				h.login, err = NewOTPSendHandlerWithMiddleware(*c.OTPSend, m)
				wire = otpSendWire(*c.OTPSend)
			}
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		if oauth {
			var oauthWire *identityhttp.WireOperation
			var origin identityhttp.Origin
			if verify {
				h.oauth, err = newOTPVerifyHandler(*c.OAuthOTPVerify, true, m)
				oauthWire, origin = otpWire(*c.OAuthOTPVerify), c.OAuthOTPVerify.Origin
			} else {
				h.oauth, err = newOTPSendHandler(*c.OAuthOTPSend, true, m)
				oauthWire, origin = otpSendWire(*c.OAuthOTPSend), c.OAuthOTPSend.Origin
			}
			if err != nil {
				return identityhttp.Feature{}, err
			}
			// The OAuth arm takes the login arm's request and response shapes;
			// beside it, only its Origin joins the documented origins.
			if wire == nil {
				wire = oauthWire
			} else if wire, err = withOTPOriginWire(wire, origin); err != nil {
				return identityhttp.Feature{}, err
			}
		}
		if c.OTPActiveStepUp != nil {
			h.stepup, err = newOTPActiveStepUpHandler(*c.OTPActiveStepUp, verify, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
			active := otpStepUpWire(*c.OTPActiveStepUp, verify)
			policy = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
			// A login or OAuth arm set wire; the step-up arm merges beside it.
			if wire != nil {
				policy.Mode = identityhttp.CSRFVariantOriginSessionState
				wire, err = mergeStepUpWire(wire, active, c.OTPActiveStepUp.TrustedOrigins)
				if err != nil {
					return identityhttp.Feature{}, err
				}
			} else {
				wire = active
			}
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: operation, Handler: h, CSRF: policy, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		if oauth {
			if wire, err = withOAuthVariantWire(wire, !login, "OAuth/OTP"); err != nil {
				return identityhttp.Feature{}, err
			}
		}
		op.Wire, err = withVariantRefusalWire(wire)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	if c.Disable != nil {
		h, err := NewDisableHandlerWithMiddleware(*c.Disable, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.mfa.disable", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = disableWire(*c.Disable)
		operations = append(operations, op)
	}
	if c.TrustedDeviceRevoke != nil {
		h, err := NewTrustedDeviceRevokeHandlerWithMiddleware(*c.TrustedDeviceRevoke, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-revoke", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = trustedDeviceRevokeWire(*c.TrustedDeviceRevoke)
		operations = append(operations, op)
	}
	if c.FactorUpdate != nil {
		h, err := NewFactorUpdateHandlerWithMiddleware(*c.FactorUpdate, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.mfa.factor-update", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = factorUpdateWire(*c.FactorUpdate)
		operations = append(operations, op)
	}
	if c.List != nil {
		h, err := NewListHandlerWithMiddleware(*c.List, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.mfa.list", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 262144})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = listWire(*c.List)
		operations = append(operations, op)
	}
	if c.RecoveryRegenerate != nil {
		h, err := NewRecoveryRegenerateHandlerWithMiddleware(*c.RecoveryRegenerate, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.mfa.recovery-regenerate", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = regenerationWire(*c.RecoveryRegenerate)
		operations = append(operations, op)
	}
	if c.RecoveryUse != nil || c.OAuthRecoveryUse != nil {
		var h http.Handler
		var wire *identityhttp.WireOperation
		if c.RecoveryUse != nil {
			login, err := NewRecoveryUseHandlerWithMiddleware(*c.RecoveryUse, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
			h, wire = login, recoveryWire(*c.RecoveryUse)
		}
		if c.OAuthRecoveryUse != nil {
			// The original-primary arm keeps an absent variant; the OAuth arm
			// owns singleton "oauth" and anything else is refused.
			oauth, err := newRecoveryUseHandler(*c.OAuthRecoveryUse, true, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
			h = &stepUpDispatch{login: h, oauth: oauth}
			if wire == nil {
				wire = recoveryWire(*c.OAuthRecoveryUse)
			} else if wire, err = withOTPOriginWire(wire, c.OAuthRecoveryUse.Origin); err != nil {
				return identityhttp.Feature{}, err
			}
			if wire, err = withOAuthVariantWire(wire, c.RecoveryUse == nil, "OAuth/recovery-code"); err != nil {
				return identityhttp.Feature{}, err
			}
			if wire, err = withVariantRefusalWire(wire); err != nil {
				return identityhttp.Feature{}, err
			}
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.mfa.recovery-use", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = wire
		operations = append(operations, op)
	}
	if c.TOTPVerify != nil || c.PasswordTOTPVerify != nil || c.VerificationTOTPVerify != nil || c.UsernameTOTPVerify != nil || c.PasskeyTOTPVerify != nil || c.PhoneOTPTOTPVerify != nil || c.PhonePasswordTOTPVerify != nil || c.OAuthTOTPVerify != nil || c.EnrollmentConfirmation != nil || c.ActiveStepUp != nil {
		h := &verifyDispatch{passwordDefault: c.TOTPVerify == nil && c.PasswordTOTPVerify != nil}
		var err error
		policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
		if c.TOTPVerify != nil {
			if c.TOTPVerify.PasskeyPrimary || c.TOTPVerify.PhoneOTPPrimary || c.TOTPVerify.OAuthPrimary {
				return identityhttp.Feature{}, identityhttp.ErrInvalidInput
			}
			h.login, err = NewTOTPVerifyHandlerWithMiddleware(*c.TOTPVerify, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		if c.PasswordTOTPVerify != nil {
			if c.PasswordTOTPVerify.PasskeyPrimary || c.PasswordTOTPVerify.OAuthPrimary {
				return identityhttp.Feature{}, identityhttp.ErrInvalidInput
			}
			if c.TOTPVerify != nil {
				a, b := *c.TOTPVerify, *c.PasswordTOTPVerify
				if a.Origin != b.Origin || a.CallbackURL != b.CallbackURL || a.ActorID != b.ActorID || a.PolicyRevision != b.PolicyRevision || a.Audience != b.Audience {
					return identityhttp.Feature{}, identityhttp.ErrInvalidInput
				}
			}
			password := *c.PasswordTOTPVerify
			password.PasswordPrimary = true
			h.password, err = NewTOTPVerifyHandlerWithMiddleware(password, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		if c.EnrollmentConfirmation != nil {
			h.enrollment, err = NewEnrollmentConfirmationHandlerWithMiddleware(*c.EnrollmentConfirmation, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
			policy.Mode = identityhttp.CSRFSessionState
			policy.TokenHeader = "X-CSRF-Token"
			if c.TOTPVerify != nil || c.PasswordTOTPVerify != nil || c.VerificationTOTPVerify != nil || c.UsernameTOTPVerify != nil || c.PasskeyTOTPVerify != nil || c.PhoneOTPTOTPVerify != nil || c.PhonePasswordTOTPVerify != nil || c.OAuthTOTPVerify != nil {
				policy.Mode = identityhttp.CSRFVariantOriginSessionState
			}
		}
		if c.ActiveStepUp != nil {
			h.stepup, err = NewActiveStepUpHandlerWithMiddleware(*c.ActiveStepUp, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
			policy.Mode = identityhttp.CSRFSessionState
			policy.TokenHeader = "X-CSRF-Token"
			if c.TOTPVerify != nil || c.PasswordTOTPVerify != nil || c.VerificationTOTPVerify != nil || c.UsernameTOTPVerify != nil || c.PasskeyTOTPVerify != nil || c.PhoneOTPTOTPVerify != nil || c.PhonePasswordTOTPVerify != nil || c.OAuthTOTPVerify != nil {
				policy.Mode = identityhttp.CSRFVariantOriginSessionState
			}
		}
		if c.VerificationTOTPVerify != nil {
			if c.VerificationTOTPVerify.PasswordPrimary || c.VerificationTOTPVerify.PasskeyPrimary || c.VerificationTOTPVerify.PhoneOTPPrimary || c.VerificationTOTPVerify.OAuthPrimary {
				return identityhttp.Feature{}, identityhttp.ErrInvalidInput
			}
			h.verification, err = NewTOTPVerifyHandlerWithMiddleware(*c.VerificationTOTPVerify, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		if c.UsernameTOTPVerify != nil {
			if c.UsernameTOTPVerify.PasskeyPrimary || c.UsernameTOTPVerify.OAuthPrimary {
				return identityhttp.Feature{}, identityhttp.ErrInvalidInput
			}
			username := *c.UsernameTOTPVerify
			username.PasswordPrimary = true
			h.username, err = NewTOTPVerifyHandlerWithMiddleware(username, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		if c.PasskeyTOTPVerify != nil {
			passkey := *c.PasskeyTOTPVerify
			if passkey.PasswordPrimary || passkey.OAuthPrimary {
				return identityhttp.Feature{}, identityhttp.ErrInvalidInput
			}
			passkey.PasskeyPrimary = true
			h.passkey, err = NewTOTPVerifyHandlerWithMiddleware(passkey, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		if c.PhoneOTPTOTPVerify != nil {
			phoneOTP := *c.PhoneOTPTOTPVerify
			if phoneOTP.PasswordPrimary || phoneOTP.PasskeyPrimary || phoneOTP.OAuthPrimary {
				return identityhttp.Feature{}, identityhttp.ErrInvalidInput
			}
			phoneOTP.PhoneOTPPrimary = true
			h.phoneOTP, err = NewTOTPVerifyHandlerWithMiddleware(phoneOTP, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		if c.PhonePasswordTOTPVerify != nil {
			phonePassword := *c.PhonePasswordTOTPVerify
			if phonePassword.PasskeyPrimary || phonePassword.PhoneOTPPrimary || phonePassword.OAuthPrimary {
				return identityhttp.Feature{}, identityhttp.ErrInvalidInput
			}
			phonePassword.PasswordPrimary = true
			h.phonePassword, err = NewTOTPVerifyHandlerWithMiddleware(phonePassword, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		if c.OAuthTOTPVerify != nil {
			oauth := *c.OAuthTOTPVerify
			if oauth.PasswordPrimary || oauth.PasskeyPrimary || oauth.PhoneOTPPrimary {
				return identityhttp.Feature{}, identityhttp.ErrInvalidInput
			}
			oauth.OAuthPrimary = true
			h.oauth, err = NewTOTPVerifyHandlerWithMiddleware(oauth, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.mfa.totp-verify", Handler: h, CSRF: policy, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = selectedVerifyWire(c)
		operations = append(operations, op)
	}
	if c.Enable != nil {
		h, err := NewEnableHandlerWithMiddleware(*c.Enable, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.mfa.enable", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 32768})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = enableWire(*c.Enable)
		operations = append(operations, op)
	}
	if c.SecurityKeyOptions != nil {
		h, err := NewSecurityKeyOptionsHandlerWithMiddleware(*c.SecurityKeyOptions, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: securityKeyOptionsOperation, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = securityKeyOptionsWire(*c.SecurityKeyOptions)
		operations = append(operations, op)
	}
	if c.SecurityKeyVerify != nil {
		h, err := NewSecurityKeyVerifyHandlerWithMiddleware(*c.SecurityKeyVerify, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: securityKeyVerifyOperation, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = securityKeyVerifyWire(*c.SecurityKeyVerify)
		operations = append(operations, op)
	}
	for _, verify := range []bool{false, true} {
		login := c.SecurityKeyAssertOptions != nil
		operation, size := securityKeyAssertOptionsOperation, uint64(300000)
		if verify {
			login, operation, size = c.SecurityKeyAssertVerify != nil, securityKeyAssertVerifyOperation, 16384
		}
		if !login && c.SecurityKeyStepUp == nil {
			continue
		}
		h := &stepUpDispatch{}
		policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
		var wire *identityhttp.WireOperation
		var err error
		if login {
			if verify {
				h.login, err = NewSecurityKeyAssertVerifyHandlerWithMiddleware(*c.SecurityKeyAssertVerify, m)
				if err == nil {
					wire, err = securityKeyAssertVerifyWire(*c.SecurityKeyAssertVerify)
				}
			} else {
				h.login, err = NewSecurityKeyAssertOptionsHandlerWithMiddleware(*c.SecurityKeyAssertOptions, m)
				wire = securityKeyAssertOptionsWire(*c.SecurityKeyAssertOptions)
			}
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		if c.SecurityKeyStepUp != nil {
			h.stepup, err = newSecurityKeyStepUpHandler(*c.SecurityKeyStepUp, verify, m)
			if err != nil {
				return identityhttp.Feature{}, err
			}
			active := securityKeyStepUpWire(*c.SecurityKeyStepUp, verify)
			policy = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
			if login {
				policy.Mode = identityhttp.CSRFVariantOriginSessionState
				wire, err = mergeStepUpWire(wire, active, c.SecurityKeyStepUp.TrustedOrigins)
				if err != nil {
					return identityhttp.Feature{}, err
				}
			} else {
				wire = active
			}
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: operation, Handler: h, CSRF: policy, MaximumSerializedBytes: size})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire, err = withVariantRefusalWire(wire)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	if c.URI != nil {
		h, err := NewURIHandlerWithMiddleware(*c.URI, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.mfa.totp-uri", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = uriWire(*c.URI)
		operations = append(operations, op)
	}
	// The login methods share the same original flow/device cookie contract,
	// and the enrollment routes share one original session cookie contract.
	// HTTP's document owner requires one declaration per global component, so
	// keep these two canonical declarations once without merging other schemes
	// or allowing conflicting definitions to hide a composition error.
	browser := make(map[string][]byte, 3)
	for i := range operations {
		wire := operations[i].Wire
		kept := wire.SecuritySchemes[:0]
		for _, component := range wire.SecuritySchemes {
			if component.Name == "MFAOriginalFlow" || component.Name == "MFABrowserDevice" || component.Name == "MFAEnrollmentSession" {
				if previous, exists := browser[component.Name]; exists {
					if !bytes.Equal(previous, component.Definition) {
						return identityhttp.Feature{}, identityhttp.ErrInvalidInput
					}
					continue
				}
				browser[component.Name] = component.Definition
			}
			kept = append(kept, component)
		}
		wire.SecuritySchemes = kept
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/mfa", Operations: operations})
}

func totpWire(c TOTPVerifyConfig) *identityhttp.WireOperation {
	text := func(max int) any { return map[string]any{"type": "string", "minLength": 1, "maxLength": max} }
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	codes := map[string]any{"type": "string", "enum": []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "denied", "unavailable", "conflict", "in_progress", "unknown", "replay"}}
	success := object([]string{"signedIn", "commitOutcome", "commandID", "sessionID"}, map[string]any{"signedIn": map[string]any{"const": true}, "commitOutcome": map[string]any{"const": "committed"}, "commandID": id, "sessionID": text(128)})
	failure := object([]string{"signedIn", "commitOutcome", "error"}, map[string]any{"signedIn": map[string]any{"const": false}, "commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}}, "commandID": id, "error": codes})
	response := func(schema any) any {
		return map[string]any{"description": "No-store original outcome; no credential or subject in JSON.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	responses["200"].(map[string]any)["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "Fresh original committed session only; never on retry or ambiguity.", "schema": text(4096)}, "X-CSRF-Token": map[string]any{"description": "Original session/version synchronizer, only with the fresh bearer.", "schema": text(256)}}
	if c.LogoutCSRFCookie != nil {
		attributes, _ := c.LogoutCSRFCookie.DeletionAttributes()
		cookies := responses["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"].(map[string]any)
		cookies["description"] = cookies["description"].(string) + " A separate " + attributes.Name + " Secure, host-only, Path=/, browser-readable cookie carries exactly the original X-CSRF-Token value with the original Remember lifetime and explicit SameSite, for RP-initiated logout confirmation. It is not the session bearer. Never delivered on retry, ambiguity, error or cancellation. Keep each Set-Cookie field separate."
	}
	for _, status := range []string{"202", "400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(map[string]any{"oneOf": []any{object([]string{"error"}, map[string]any{"error": codes}), failure}})
	}
	responses["202"].(map[string]any)["description"] = "The outcome is not known yet (unknown) or the command is still running (in_progress): repeat the same commandID. No credential or subject in JSON."
	responses["503"].(map[string]any)["description"] = "An outage before an outcome; no credential or subject in JSON."
	plain := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = plain
	responses["408"] = map[string]any{"description": "Canceled during shared origin admission, before native completion.", "content": map[string]any{"text/plain": plain}}
	for _, status := range []string{"202", "409", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	proof := map[string]any{"type": "string", "minLength": 32, "maxLength": 4096, "writeOnly": true}
	code := map[string]any{"type": "string", "minLength": 4, "maxLength": 128, "writeOnly": true, "description": "Opaque bounded input; native enrolled TOTP profile owns mismatch and shared attempts."}
	body := object([]string{"commandID", "preAuthID", "challengeID", "factorID", "token", "code", "callbackURL", "trustDevice"}, map[string]any{"commandID": id, "preAuthID": id, "challengeID": id, "factorID": id, "token": proof, "code": code, "callbackURL": map[string]any{"const": c.CallbackURL}, "trustDevice": map[string]any{"type": "boolean", "description": "Native unsupported trusted-device requests deny; never silently ignored."}})
	definition := map[string]any{"operationId": "identity.mfa.totp-verify", "description": "Explicit browser TOTP completion for the selected native original-primary continuation. Exact tenant/HTTPS/Origin/callback and original flow/device cookies required. No Idempotency-Key, Authorization, query, redirect or automatic retry. IP admission precedes owning original source and subject/challenge quotas; native protected factor/risk/one-use/session authority remains decisive. Only a fresh error-free committed result delivers credentials. Expired-proof history uses explicit native recovery.", "security": []any{map[string]any{"MFAOriginalFlow": []string{}, "MFABrowserDevice": []string{}}}, "parameters": []any{map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"const": string(c.Origin)}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": body}}}, "responses": responses}
	data, _ := json.Marshal(definition)
	return &identityhttp.WireOperation{Definition: data, SecuritySchemes: mfaBrowserSchemes()}
}

// Format redacts selected borrowed owners and configuration.
func (FeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfahttp.FeatureConfig(redacted)"))
}

// MarshalJSON rejects implicit configuration/credential export.
func (FeatureConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText rejects implicit export and map-key disclosure.
func (FeatureConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// LogValue emits only a fixed redacted marker.
func (FeatureConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.FeatureConfig(redacted)")
}

// LogValue emits only a fixed redacted marker.
func (TOTPVerifyConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.TOTPVerifyConfig(redacted)")
}

// mfaBrowserSchemes are the original flow and device cookie schemes every
// MFA continuation route shares, defined once so selections can merge them.
func mfaBrowserSchemes() []identityhttp.WireComponent {
	flow, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-identity_flow", "description": "Original native browser-flow possession, not a session."})
	device, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-identity_device", "description": "Signed browser correlation, not a trusted MFA device."})
	return []identityhttp.WireComponent{{Name: "MFAOriginalFlow", Definition: flow}, {Name: "MFABrowserDevice", Definition: device}}
}
