package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	authorizationpg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type revokeRecordAuthority struct {
	directory     kernel.DirectoryAuthorityAdmission
	credential    *kernel.CredentialAdmission
	identifier    *kernel.VerifiedIdentifierAdmission
	policy        kernel.UserAuthorizationAdmission
	factor        *session.MFAAuthenticationSpec
	trustedDevice *session.TrustedDeviceAuthenticationSpec
	passkey       bool
	mfaPasskey    bool
	organization  bool
	oauth         bool
	ssoMethod     string
}

func (r *Repository) ssoRevokeProfile(method, operationID string) (IdentifierAdmissionConfig, OrganizationSessionAuthority) {
	if operationID == kernel.SSOOIDCLogoutOperation().OperationID {
		if method == "sso-oidc" && r.revokeSSOOIDC != nil {
			return r.revokeSSOOIDC.Profile, r.revokeSSOOIDC.Authority
		}
		return IdentifierAdmissionConfig{}, nil
	}
	if operationID == kernel.SSOSAMLLogoutStartOperation().OperationID {
		if method == "sso-saml" && r.revokeSSOSAML != nil {
			return r.revokeSSOSAML.Profile, r.revokeSSOSAML.Authority
		}
		return IdentifierAdmissionConfig{}, nil
	}
	// Audit Export borrows the configured cookie owner's original authority
	// fences, not its ephemeral revocation input. Its caller validates the exact
	// registered Work before reaching this selection; no revoke is authorized.
	// A cookie set revocation admits the same enterprise callers as a cookie
	// revoke-one: its exact synchronizer is fenced in the set's Work.
	if r.cookieRevoke != nil || r.cookieRevokeSet != nil || operationID == kernel.AuditExportRegistration().Operation.OperationID {
		if method == "sso-oidc" && r.revokeSSOOIDC != nil {
			return r.revokeSSOOIDC.Profile, r.revokeSSOOIDC.Authority
		}
		if method == "sso-oauth2" && r.revokeSSOOAuth2 != nil {
			return r.revokeSSOOAuth2.Profile, r.revokeSSOOAuth2.Authority
		}
		if method == "sso-saml" && r.revokeSSOSAML != nil {
			return r.revokeSSOSAML.Profile, r.revokeSSOSAML.Authority
		}
	}
	return IdentifierAdmissionConfig{}, nil
}

func copySingleFactorAdmission(c SingleFactorSessionAdmissionConfig) SingleFactorSessionAdmissionConfig {
	if p := c.Verified; p != nil {
		copied := *p
		c.Verified = &copied
	}
	if p := c.OAuth; p != nil {
		copied := *p
		c.OAuth = &copied
	}
	if p := c.OTP; p != nil {
		copied := *p
		c.OTP = &copied
	}
	if p := c.MagicLink; p != nil {
		copied := *p
		c.MagicLink = &copied
	}
	return c
}

// Method choice comes from immutable stored provenance, not an authentication
// fallback. Structural mapping still grants no permission; final owner checks
// run in the original Work and retain every original security epoch.
func (r *Repository) revokeRecordAdmission(record session.Session, b identity.CommandBinding) (revokeRecordAuthority, error) {
	deny := func() (revokeRecordAuthority, error) { return revokeRecordAuthority{}, identity.ForbiddenError{} }
	s, err := record.Bindings()
	if r == nil || err != nil || s.TenantID != b.TenantID || s.UserID != b.UserID || string(b.ActorID) != string(s.UserID) || b.ActorKind != authorization.SubjectUser {
		return deny()
	}
	if s.Authentication.Kind == session.AuthenticationTrustedDevice {
		op := session.RevokeOneOperation()
		if r.revokeTrustedDevicePassword == nil || r.cookieRevoke == nil || b.OperationID != op.OperationID || b.SchemaID != op.SchemaID || b.SchemaVersion != op.SchemaVersion || b.RecordID != s.SessionID {
			return deny()
		}
		csrf, csrfErr := record.CSRFState().Bindings()
		if csrfErr != nil || record.CSRFState().Check(csrf.Binding, r.cookieRevoke.token, r.cookieRevoke.key) != nil {
			return deny()
		}
		directory, credential, policy, err := trustedDevicePasswordSessionAdmission(*r.revokeTrustedDevicePassword, record, b)
		device, deviceErr := record.TrustedDeviceAuthentication().Bindings()
		if err != nil || deviceErr != nil {
			return deny()
		}
		return revokeRecordAuthority{directory: directory, credential: &credential, policy: policy, trustedDevice: &device}, nil
	}
	if s.Authentication.Kind == session.AuthenticationVerified {
		vector, _ := s.Authority.Bindings()
		method := s.Authentication.Proof.Method
		if isEnterpriseSessionMethod(method) {
			profile, organization := r.ssoRevokeProfile(method, b.OperationID)
			if organization == nil {
				return deny()
			}
			directory, credential, policy, err := ssoCredentialSessionAdmission(profile, record, b)
			if err != nil {
				return deny()
			}
			return revokeRecordAuthority{directory: directory, credential: &credential, policy: policy, organization: true, ssoMethod: method}, nil
		}
		if vector.Organization.Present {
			if r.revokeOrganizationPassword == nil {
				return deny()
			}
			if _, err := record.CSRFState().Bindings(); err == nil {
				return deny()
			}
			if record.MFAAuthentication() != (session.MFAAuthentication{}) {
				if !r.revokeOrganizationMFAPassword || r.revokeMFAPassword == nil {
					return deny()
				}
				directory, credential, policy, err := OriginalOrganizationMFAPasswordSessionAdmission(r.revokeOrganizationPassword.Profile, record, b)
				factor, factorErr := record.MFAAuthentication().Bindings()
				if err != nil || factorErr != nil {
					return deny()
				}
				return revokeRecordAuthority{directory: directory, credential: &credential, policy: policy, factor: &factor, organization: true}, nil
			}
			directory, credential, policy, err := OriginalOrganizationPasswordSessionAdmission(r.revokeOrganizationPassword.Profile, record, b)
			if err != nil {
				return deny()
			}
			return revokeRecordAuthority{directory: directory, credential: &credential, policy: policy, organization: true}, nil
		}
		if s.Authentication.Proof.Method == "passkey" || vector.Passkey.Present {
			if record.MFAAuthentication() != (session.MFAAuthentication{}) {
				if r.revokeMFAPasskey == nil {
					return deny()
				}
				directory, credential, policy, err := passkeyMFASessionAdmission(r.revokeMFAPasskey.profile, record, b)
				factor, factorErr := record.MFAAuthentication().Bindings()
				if err != nil || factorErr != nil {
					return deny()
				}
				return revokeRecordAuthority{directory: directory, credential: &credential, policy: policy, factor: &factor, mfaPasskey: true}, nil
			}
			if r.revokePasskey == nil {
				return deny()
			}
			directory, credential, policy, err := passkeySessionAdmission(r.revokePasskey.profile, record, b)
			if err != nil {
				return deny()
			}
			return revokeRecordAuthority{directory: directory, credential: &credential, policy: policy, passkey: true}, nil
		}
		if record.MFAAuthentication() != (session.MFAAuthentication{}) && s.Authentication.Proof.Method == "oauth" {
			// An OAuth MFA session revokes only under the explicit OAuth MFA
			// selection, fenced by its provider credential and its factor.
			if r.revokeAdmission == nil || r.revokeAdmission.OAuth == nil || !r.revokeAdmission.OAuthMFA {
				return deny()
			}
			directory, credential, policy, err := oauthMFASessionAdmission(*r.revokeAdmission.OAuth, record, b)
			factor, factorErr := record.MFAAuthentication().Bindings()
			if err != nil || factorErr != nil {
				return deny()
			}
			return revokeRecordAuthority{directory: directory, credential: &credential, policy: policy, factor: &factor, oauth: true}, nil
		}
		if record.MFAAuthentication() != (session.MFAAuthentication{}) {
			if r.revokeMFAPassword == nil {
				return deny()
			}
			directory, credential, policy, err := passwordMFASessionAdmission(*r.revokeMFAPassword, record, b, s.SessionID, s.Version)
			factor, factorErr := record.MFAAuthentication().Bindings()
			if err != nil || factorErr != nil {
				return deny()
			}
			return revokeRecordAuthority{directory: directory, credential: &credential, policy: policy, factor: &factor}, nil
		}
		var profile *IdentifierAdmissionConfig
		if r.revokeAdmission != nil {
			profile = r.revokeAdmission.Verified
			if s.Authentication.Proof.Method == "oauth" && r.revokeAdmission.OAuth != nil {
				profile = r.revokeAdmission.OAuth
			}
		} else if r.issueAdmission != nil {
			p := IdentifierAdmissionConfig(*r.issueAdmission)
			profile = &p
		}
		if profile == nil {
			return deny()
		}
		directory, credential, policy, err := sessionAdmissionBindings(*profile, record, b, s.SessionID, s.Version)
		if profile.AuthenticationMethod == "oauth" {
			directory, credential, policy, err = OriginalOAuthSessionAdmission(*profile, record, b)
			if err != nil {
				return deny()
			}
			return revokeRecordAuthority{directory: directory, credential: &credential, policy: policy, oauth: true}, nil
		}
		if err != nil {
			return deny()
		}
		return revokeRecordAuthority{directory: directory, credential: &credential, policy: policy}, nil
	}
	if r.revokeAdmission == nil {
		return deny()
	}
	var query kernel.DirectoryAuthorityQuery
	var policy kernel.UserAuthorizationAdmission
	var original verifiedIdentifierProvenance
	var factor *session.MFAAuthenticationSpec
	a, _ := s.Authority.Bindings()
	switch s.Authentication.Kind {
	case session.AuthenticationOTP:
		var q kernel.DirectoryAuthorityQuery
		var scope authorizationpg.AuthorityScope
		var e error
		if record.MFAAuthentication() != (session.MFAAuthentication{}) {
			// The SMS-code primary plus TOTP carries its factor; it never
			// falls back to single-factor OTP admission.
			if r.revokeMFAPhoneOTP == nil {
				return deny()
			}
			q, scope, e = mfaPhoneOTPSessionAdmission(*r.revokeMFAPhoneOTP, record)
			m, me := record.MFAAuthentication().Bindings()
			if me != nil {
				return deny()
			}
			factor = &m
		} else {
			if r.revokeAdmission.OTP == nil {
				return deny()
			}
			q, scope, e = otpSessionAdmission(*r.revokeAdmission.OTP, record)
		}
		if e != nil {
			return deny()
		}
		p, _ := record.OTPAuthentication().Bindings()
		query, policy, original = q, kernel.UserAuthorizationAdmission{Scope: scope, Version: a.Authorization.Version}, verifiedIdentifierProvenance{p.IdentifierID, p.IdentifierKind, p.IdentifierVersion, p.VerificationVersion}
	case session.AuthenticationMagicLink:
		var q kernel.DirectoryAuthorityQuery
		var scope authorizationpg.AuthorityScope
		var e error
		if record.MFAAuthentication() != (session.MFAAuthentication{}) {
			if r.revokeMFAMagicLink == nil {
				return deny()
			}
			q, scope, e = mfaMagicLinkSessionAdmission(*r.revokeMFAMagicLink, record)
			m, me := record.MFAAuthentication().Bindings()
			if me != nil {
				return deny()
			}
			factor = &m
		} else {
			if r.revokeAdmission.MagicLink == nil {
				return deny()
			}
			q, scope, e = magicLinkSessionAdmission(*r.revokeAdmission.MagicLink, record)
		}
		if e != nil {
			return deny()
		}
		p, _ := record.MagicLinkAuthentication().Bindings()
		query, policy, original = q, kernel.UserAuthorizationAdmission{Scope: scope, Version: a.Authorization.Version}, verifiedIdentifierProvenance{p.IdentifierID, identity.IdentifierEmail, p.IdentifierVersion, p.VerificationVersion}
	default:
		return deny()
	}
	identifier := kernel.VerifiedIdentifierAdmission{IdentifierID: original.id, Kind: original.kind, IdentifierVersion: original.version, VerificationVersion: original.verification, User: kernel.UserAuthorityAdmission{UserAuthorityVersion: a.User.Version, IdentifierAuthorityVersion: a.Identifier.Version, CredentialAuthorityVersion: a.Credential.Version}}
	return revokeRecordAuthority{directory: kernel.DirectoryAuthorityAdmission{Query: query, GlobalVersion: a.Global.Version, TenantVersion: a.Tenant.Version}, identifier: &identifier, policy: policy, factor: factor}, nil
}

func (r *Repository) requireRevokeRecordAuthority(ctx context.Context, w kernel.Work, record session.Session, b identity.CommandBinding) error {
	return r.requireRevokeRecordAuthorityFor(ctx, w, r, record, b)
}

// Called only after the family/session locks, retaining the selection owner's
// lock order rather than acquiring organization locks during key derivation.
func (r *Repository) requireRevokeOrganization(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, b identity.CommandBinding, original session.Session) error {
	s, err := original.Bindings()
	if err != nil {
		return err
	}
	v, _ := s.Authority.Bindings()
	if !v.Organization.Present {
		return nil
	}
	method := s.Authentication.Proof.Method
	if s.Authentication.Kind == session.AuthenticationVerified && isEnterpriseSessionMethod(method) {
		_, organization := r.ssoRevokeProfile(method, b.OperationID)
		if organization == nil {
			return identity.ForbiddenError{}
		}
		return organization.RequireOrganizationSession(ctx, w, owner, original)
	}
	if r.revokeOrganizationPassword == nil {
		return identity.ForbiddenError{}
	}
	return r.revokeOrganizationPassword.Authority.RequireOrganizationSession(ctx, w, owner, original)
}

func (r *Repository) requireRevokeRecordAuthorityFor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session, b identity.CommandBinding) error {
	a, err := r.revokeRecordAdmission(record, b)
	if err != nil {
		return err
	}
	if b.OperationID == kernel.SSOOIDCLogoutOperation().OperationID || b.OperationID == kernel.SSOSAMLLogoutStartOperation().OperationID {
		if a.credential == nil {
			return identity.ForbiddenError{}
		}
		return requireSSOLogoutRecordAuthority(ctx, w, owner, record, a)
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, a.directory); err != nil {
		return err
	}
	if a.ssoMethod != "" {
		if a.credential == nil {
			return identity.ForbiddenError{}
		}
		if err := w.RequireLinkedSSOOIDCProviderCredential(ctx, owner, *a.credential); err != nil {
			return err
		}
	} else if a.credential != nil {
		if _, err := w.RequireActiveCredential(ctx, owner, *a.credential); err != nil {
			return err
		}
	} else if a.identifier != nil {
		if err := w.RequireVerifiedIdentifier(ctx, owner, *a.identifier); err != nil {
			return err
		}
	} else {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveUserAuthorization(ctx, owner, a.policy); err != nil {
		return err
	}
	if a.ssoMethod == "sso-oauth2" {
		return mfapg.RequireSSOOAuth2SessionFactors(ctx, w, owner, record)
	}
	if a.ssoMethod == "sso-oidc" {
		return mfapg.RequireSSOOIDCSessionFactors(ctx, w, owner, record)
	}
	if a.ssoMethod == "sso-saml" {
		return mfapg.RequireSSOSAMLSessionFactors(ctx, w, owner, record)
	}
	if a.oauth {
		if a.credential == nil {
			return identity.ForbiddenError{}
		}
		if err := w.RequireLinkedProviderCredential(ctx, owner, *a.credential); err != nil {
			return err
		}
		// A single-factor OAuth session needs known-empty factors; an OAuth MFA
		// session falls through to its recorded factor fence below.
		if a.factor == nil {
			if b.OperationID == kernel.OAuthLogoutStartOperation().OperationID {
				return mfapg.RequireOAuthLogoutStartFactors(ctx, w, owner, record)
			}
			return mfapg.RequireOAuthSessionFactors(ctx, w, owner, record)
		}
	}
	if a.passkey {
		return r.revokePasskey.authority.RequirePasskeySession(ctx, w, owner, r.revokePasskey.profile.RPNamespace, record)
	}
	if a.trustedDevice != nil {
		return mfapg.RequireTOTPSessionFactor(ctx, w, owner, b.UserID, a.trustedDevice.FactorID, mfapg.TOTPSessionFactorState{EnrollmentVersion: a.trustedDevice.EnrollmentVersion, AuthorityVersion: a.trustedDevice.FactorAuthorityVersion})
	}
	if a.factor != nil {
		var err error
		if a.factor.Method == "security-key" {
			err = mfapg.RequireSecurityKeySessionFactor(ctx, w, owner, b.UserID, a.factor.FactorID, mfapg.SecurityKeySessionFactorState{EnrollmentVersion: a.factor.EnrollmentVersion, AuthorityVersion: a.factor.FactorAuthorityVersion})
		} else if a.factor.Method == "otp" {
			err = mfapg.RequireOTPSessionFactor(ctx, w, owner, b.UserID, a.factor.FactorID, mfapg.OTPSessionFactorState{EnrollmentVersion: a.factor.EnrollmentVersion, AuthorityVersion: a.factor.FactorAuthorityVersion})
		} else {
			err = mfapg.RequireTOTPSessionFactor(ctx, w, owner, b.UserID, a.factor.FactorID, mfapg.TOTPSessionFactorState{EnrollmentVersion: a.factor.EnrollmentVersion, AuthorityVersion: a.factor.FactorAuthorityVersion})
		}
		if err != nil {
			return err
		}
	}
	if a.mfaPasskey {
		// Match native passkey signin/enrollment: factor authority precedes
		// mapping locks, whose credential rows signin later updates.
		return r.revokeMFAPasskey.authority.RequireMFAPasskeySession(ctx, w, owner, r.revokeMFAPasskey.profile.RPNamespace, record)
	}
	return nil
}

func requireSSOLogoutRecordAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session, a revokeRecordAuthority) error {
	s, err := record.Bindings()
	if err != nil {
		return err
	}
	var scope func(context.Context, kernel.FeatureExecutionContributor, identity.TenantID, identity.UserID, string, uint64) error
	var credential func(context.Context, kernel.FeatureExecutionContributor, kernel.CredentialAdmission, string, uint64) error
	var factors func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, session.Session) error
	switch a.ssoMethod {
	case "sso-oidc":
		scope, credential, factors = w.RequireSSOOIDCLogoutScope, w.RequireLinkedSSOOIDCLogoutCredential, mfapg.RequireSSOOIDCLogoutFactors
	case "sso-saml":
		scope, credential, factors = w.RequireSSOSAMLLogoutStartScope, w.RequireLinkedSSOSAMLLogoutStartCredential, mfapg.RequireSSOSAMLLogoutStartFactors
	default:
		return identity.ForbiddenError{}
	}
	if err := scope(ctx, owner, s.TenantID, s.UserID, s.SessionID, s.Version); err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, a.directory); err != nil {
		return err
	}
	if err := credential(ctx, owner, *a.credential, s.SessionID, s.Version); err != nil {
		return err
	}
	if err := w.RequireActiveUserAuthorization(ctx, owner, a.policy); err != nil {
		return err
	}
	return factors(ctx, w, owner, record)
}
