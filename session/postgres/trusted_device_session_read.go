package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
)

func selectedTrustedDeviceSessionAdmission(c SelectedSessionAdmissionConfig) ([]session.AuthenticationKind, string, error) {
	p := c.TrustedDevicePassword
	if p == nil || !p.valid() || p.AuthenticationMethod != "password" || p.CredentialKind != identity.CredentialPassword || p.CredentialOwner != "identity/password" {
		return nil, "", session.ErrInvalidInput
	}
	c.TrustedDevicePassword = nil
	common := OTPAdmissionConfig{p.GlobalAuthorityID, p.PolicyNamespace, p.Audience}
	var profiles []OTPAdmissionConfig
	for _, profile := range []*IdentifierAdmissionConfig{c.SingleFactor.Verified, c.SingleFactor.OAuth, c.MFAPassword} {
		if profile != nil {
			profiles = append(profiles, OTPAdmissionConfig{profile.GlobalAuthorityID, profile.PolicyNamespace, profile.Audience})
		}
	}
	for _, profile := range []*MagicLinkAdmissionConfig{c.SingleFactor.MagicLink, c.MFAMagicLink} {
		if profile != nil {
			profiles = append(profiles, OTPAdmissionConfig(*profile))
		}
	}
	if profile := c.SingleFactor.OTP; profile != nil {
		profiles = append(profiles, *profile)
	}
	if profile := c.Passkey; profile != nil {
		profiles = append(profiles, OTPAdmissionConfig{profile.Profile.GlobalAuthorityID, profile.Profile.PolicyNamespace, profile.Profile.Audience})
	}
	if profile := c.MFAPasskey; profile != nil {
		profiles = append(profiles, OTPAdmissionConfig{profile.Profile.GlobalAuthorityID, profile.Profile.PolicyNamespace, profile.Profile.Audience})
	}
	if profile := c.OrganizationPassword; profile != nil {
		profiles = append(profiles, OTPAdmissionConfig{profile.Profile.GlobalAuthorityID, profile.Profile.PolicyNamespace, profile.Profile.Audience})
	}
	if profile := c.SSOOIDC; profile != nil {
		profiles = append(profiles, OTPAdmissionConfig{profile.Profile.GlobalAuthorityID, profile.Profile.PolicyNamespace, profile.Profile.Audience})
	}
	for _, profile := range profiles {
		if profile != common {
			return nil, "", session.ErrInvalidInput
		}
	}
	var methods []session.AuthenticationKind
	var previous string
	if len(profiles) > 0 {
		var err error
		methods, previous, err = selectedSessionAdmission(c)
		if err != nil {
			return nil, "", err
		}
	}
	return append(methods, session.AuthenticationTrustedDevice), nativeAdmissionCacheProfile("native-selected-trusted-device-password-session-v1", previous, p.GlobalAuthorityID, p.PolicyNamespace, p.Audience), nil
}

type trustedDeviceSessionFactorReader interface {
	Read(context.Context, identity.TenantID, identity.UserID, string) (mfapg.TOTPSessionFactorState, error)
}

func readTrustedDeviceSessionFactor(ctx context.Context, reader trustedDeviceSessionFactorReader, record session.Session) (uint64, error) {
	s, err := record.Bindings()
	d, de := record.TrustedDeviceAuthentication().Bindings()
	if err != nil || de != nil || s.Authentication.Kind != session.AuthenticationTrustedDevice || nilIssueDependency(reader) {
		return 0, session.ErrUnauthenticated
	}
	// Device-check expiry is historical after issuance. Current active factor
	// enrollment and account authority, not a synthetic MFA proof, fence reads.
	factor, err := reader.Read(ctx, s.TenantID, s.UserID, d.FactorID)
	if err != nil {
		return 0, err
	}
	if factor.EnrollmentVersion != d.EnrollmentVersion || factor.AuthorityVersion != d.FactorAuthorityVersion {
		return 0, session.ErrUnauthenticated
	}
	return factor.AuthorityVersion, nil
}
