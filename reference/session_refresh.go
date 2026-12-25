package reference

import (
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

const sessionRefreshMigrationVersion = 1418

type sessionRefreshProfile uint8

const (
	defaultSessionRefreshProfile sessionRefreshProfile = iota
	phoneOTPSessionRefreshProfile
	passwordTOTPSessionRefreshProfile
	passwordOTPSessionRefreshProfile
	unifiedSessionRefreshProfile
	passwordRecoverySessionRefreshProfile
	passwordSecurityKeySessionRefreshProfile
)

type sessionRefreshState struct {
	executor   *sessionpg.RotationExecutor
	rotation   session.RotationConfig
	csrfKey    session.CSRFKey
	csrfKeys   []session.CSRFKey
	csrfCookie session.CSRFCookiePolicy
}

func composeSessionRefresh(c StoreConfiguration, d ReferenceDependencies, reader *session.SessionService, admission sessionpg.SingleFactorSessionAdmissionConfig, passkey *sessionpg.PasskeySessionAdmission, profile sessionRefreshProfile) (*sessionRefreshState, error) {
	if c.HTTPSession == nil || c.HTTPSession.Refresh == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_session_refresh"}
	if c.HTTPSession.Transport != session.CredentialCookie || c.Session == nil ||
		c.PasswordSignin == nil || len(c.Session.CSRFKeys) == 0 {
		return nil, invalid
	}
	selected, n := *c.HTTPSession.Refresh, c.Session.Native
	if !sessionKeysMatch(*c.Session, selected.LookupKey, selected.CSRFKey) ||
		c.PasswordSignin.Native.Issuance.Cookie != n.Cookie ||
		c.PasswordSignin.Native.Session.Schema != n.Execution.Repository.Schema {
		return nil, invalid
	}
	sessionCookie, sessionErr := n.Cookie.DeletionAttributes()
	csrfCookie, csrfErr := selected.CSRFCookie.DeletionAttributes()
	if sessionErr != nil || csrfErr != nil || sessionCookie.Name == csrfCookie.Name {
		return nil, invalid
	}
	if c.HTTPMagicLinkSessionRefresh {
		// The reader's profile must come from the actual magic-link consumer,
		// not another producer of similarly shaped email-possession evidence.
		magic := c.MagicLink
		if admission.MagicLink == nil || magic == nil || magic.Consume == nil ||
			magic.Request.Session != n.Execution.Repository ||
			!sessionIssuanceMatches(*c.Session, magic.Consume.Issuer, magic.Consume.CSRF) {
			return nil, invalid
		}
	}
	if c.HTTPEmailOTPSessionRefresh || profile == phoneOTPSessionRefreshProfile {
		if admission.OTP == nil || c.OTP == nil || c.OTP.Signin == nil {
			return nil, invalid
		}
		otp := c.OTP.Signin
		if otp.Profile != *admission.OTP || otp.Session != n.Execution.Repository ||
			!sessionIssuanceMatches(*c.Session, otp.Issuer, otp.CSRFKey) {
			return nil, invalid
		}
	}
	if c.HTTPPasskeySessionRefresh {
		if !c.Session.Passkey || c.Passkey == nil || c.Passkey.Standalone != nil || passkey == nil || passkey.Authority == nil {
			return nil, invalid
		}
		expected := sessionpg.PasskeyAdmissionConfig{
			GlobalAuthorityID: n.Execution.Profile.GlobalAuthorityID,
			PolicyNamespace:   n.Execution.Profile.PolicyNamespace,
			Audience:          n.Execution.Profile.Audience,
			RPNamespace:       c.Passkey.RPNamespace,
		}
		// Reuse the admission already installed in this exact primary reader;
		// configuration alone cannot supply its native current-RP authority.
		if passkey.Profile != expected || !sessionIssuanceMatches(*c.Session, c.Passkey.Issuer, c.Passkey.CSRF) {
			return nil, invalid
		}
	}
	config := sessionpg.RotationExecutorConfig{Execution: n.Execution, Sessions: reader}
	// Sessions completed with a security key rotate like every other
	// password-MFA session whenever the profile already rotates password MFA.
	passwordMFA := profile == passwordTOTPSessionRefreshProfile || profile == passwordOTPSessionRefreshProfile ||
		profile == unifiedSessionRefreshProfile || profile == passwordRecoverySessionRefreshProfile
	config.PasswordSecurityKey = passwordMFA && c.SecurityKeys != nil && c.SecurityKeys.Completion != nil
	var executor *sessionpg.RotationExecutor
	var err error
	switch {
	case profile == passwordRecoverySessionRefreshProfile:
		executor, err = sessionpg.NewPasswordRecoveryRotationExecutor(d.PostgreSQL, config)
	case profile == unifiedSessionRefreshProfile:
		executor, err = sessionpg.NewPasswordTOTPAndOTPRotationExecutor(d.PostgreSQL, config, *admission.OTP)
	case profile == passwordOTPSessionRefreshProfile:
		executor, err = sessionpg.NewPasswordOTPRotationExecutor(d.PostgreSQL, config)
	case profile == passwordTOTPSessionRefreshProfile:
		executor, err = sessionpg.NewPasswordTOTPRotationExecutor(d.PostgreSQL, config)
	case profile == passwordSecurityKeySessionRefreshProfile:
		config.PasswordSecurityKey = true
		executor, err = sessionpg.NewRotationExecutor(d.PostgreSQL, config)
	case profile == phoneOTPSessionRefreshProfile:
		profiles := sessionpg.SelectedSingleFactorRotationProfiles{}
		if c.HTTPMagicLinkSessionRefresh {
			profiles.MagicLink = admission.MagicLink
		}
		if c.HTTPEmailOTPSessionRefresh {
			profiles.OTP = admission.OTP
		}
		if c.HTTPPasskeySessionRefresh {
			profiles.Passkey = passkey
		}
		executor, err = sessionpg.NewSelectedSingleFactorRotationExecutorWithPhoneOTP(d.PostgreSQL, config, profiles, *admission.OTP)
	case c.HTTPPasskeySessionRefresh:
		profiles := sessionpg.SelectedSingleFactorRotationProfiles{Passkey: passkey}
		if c.HTTPMagicLinkSessionRefresh {
			profiles.MagicLink = admission.MagicLink
		}
		if c.HTTPEmailOTPSessionRefresh {
			profiles.OTP = admission.OTP
		}
		executor, err = sessionpg.NewSelectedSingleFactorRotationExecutor(d.PostgreSQL, config, profiles)
	case c.HTTPMagicLinkSessionRefresh && c.HTTPEmailOTPSessionRefresh:
		executor, err = sessionpg.NewSingleFactorRotationExecutor(d.PostgreSQL, config, *admission.MagicLink, *admission.OTP)
	case c.HTTPMagicLinkSessionRefresh:
		executor, err = sessionpg.NewMagicLinkRotationExecutor(d.PostgreSQL, config, *admission.MagicLink)
	case c.HTTPEmailOTPSessionRefresh:
		executor, err = sessionpg.NewOTPRotationExecutor(d.PostgreSQL, config, *admission.OTP)
	default:
		executor, err = sessionpg.NewRotationExecutor(d.PostgreSQL, config)
	}
	if err != nil {
		return nil, invalid
	}
	return &sessionRefreshState{
		executor: executor, rotation: session.RotationConfig{PolicyID: n.Execution.PolicyID, PolicyVersion: n.Execution.PolicyVersion,
			MaximumDuration: n.MaximumDuration, LookupKey: selected.LookupKey, TokenSize: 32, Cookie: n.Cookie},
		csrfKey: selected.CSRFKey, csrfKeys: slices.Clone(c.Session.CSRFKeys), csrfCookie: selected.CSRFCookie,
	}, nil
}
