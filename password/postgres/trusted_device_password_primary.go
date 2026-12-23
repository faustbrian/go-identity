package passwordpostgres

import (
	"crypto/sha256"
	"crypto/subtle"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func (s *SigninService) trustedDeviceIssuingPasswordPrimaryEvidence(wire, storedDigest []byte, purpose string, origin identity.CommandID, record session.SessionSpec) error {
	if s == nil || s.mfa == nil || record.Authentication.Kind != session.AuthenticationTrustedDevice || record.Audience != s.c.Profile.Audience {
		return identity.ForbiddenError{}
	}
	profile := ""
	switch purpose {
	case "identity.password.signin":
		profile = mfaSigninPrimaryProfile
	case "identity.username.signin":
		profile = usernameMFASigninPrimaryProfile
	case "identity.phone.password-signin":
		profile = phoneMFASigninPrimaryProfile
	default:
		return identity.ForbiddenError{}
	}
	primary, digest, err := decodeMFASigninPrimary(wire, s.c.VerificationKeys, s.c.Issuer, s.c.Environment, auth.ProofID(origin), string(record.TenantID), string(record.UserID))
	defer clear(primary.Signature)
	if err != nil || primary.Profile != profile || len(storedDigest) != sha256.Size || subtle.ConstantTimeCompare(storedDigest, digest[:]) != 1 || primary.CredentialID != record.Authentication.CredentialID || primary.CredentialVersion != record.Authentication.CredentialVersion {
		return identity.ForbiddenError{}
	}
	return nil
}

func (s *SigninService) trustedDevicePasswordPrimaryEvidence(wire, storedDigest []byte, scope mfa.ContinuationSpec, record session.SessionSpec, recipient kernel.RecipientRecord) (mfaSigninPrimary, error) {
	deny := func() (mfaSigninPrimary, error) { return mfaSigninPrimary{}, identity.ForbiddenError{} }
	if s == nil || s.mfa == nil || scope.VerificationCommandID != "" || scope.PasskeyCommandID != "" || record.Authentication.Kind != session.AuthenticationTrustedDevice || scope.TenantID != record.TenantID || scope.SubjectID != identity.SubjectID(record.UserID) || scope.Audience != record.Audience || record.Audience != s.c.Profile.Audience {
		return deny()
	}
	if _, err := mfa.NewPartialAuthContinuation(scope); err != nil {
		return deny()
	}
	remember, rememberErr := scope.RememberPolicy.Bindings()
	selectedRemember, selectedRememberErr := record.Remember.Bindings()
	if rememberErr != nil || selectedRememberErr != nil || remember != selectedRemember {
		return deny()
	}
	primary, digest, err := decodeMFASigninPrimary(wire, s.c.VerificationKeys, s.c.Issuer, s.c.Environment, scope.PrimaryProofID, string(scope.TenantID), string(scope.SubjectID))
	if err != nil || primary.Profile != s.mfaPrimaryProfile() || len(storedDigest) != sha256.Size || subtle.ConstantTimeCompare(storedDigest, digest[:]) != 1 || digest != scope.PrimaryProofDigest {
		return deny()
	}
	proof := primary.Proof
	metadata := record.Authentication
	if proof != metadata.Proof || primary.ProofVersion != metadata.ProofVersion || primary.CredentialID != metadata.CredentialID || primary.CredentialVersion != metadata.CredentialVersion || proof.Assurance != auth.AssuranceSingleFactor || !proof.IssuedAt.Equal(scope.IssuedAt) || !proof.ExpiresAt.Equal(scope.PrimaryProofExpiresAt) {
		return deny()
	}
	authority, err := record.Authority.Bindings()
	if err != nil {
		return deny()
	}
	// Session/family and device-factor dimensions belong to the completion
	// owner. Every original password-owned security epoch remains unchanged.
	original := primary.Authority
	if authority.Global != original.Global || authority.Tenant != original.Tenant || authority.User != original.User || authority.Identifier != original.Identifier || authority.Credential != original.Credential || authority.Authorization != original.Authorization {
		return deny()
	}
	kind := identity.IdentifierEmail
	if s.c.Phone != nil {
		kind = identity.IdentifierPhone
		profile := s.c.Phone.Profile()
		if recipient.Query.NormalizationProfile != profile.ID || recipient.Query.NormalizationVersion != profile.Version {
			return deny()
		}
	}
	if recipient.Validate() != nil || recipient.Suppressed || recipient.Query.TenantID != scope.TenantID || recipient.Query.UserID != "" || recipient.Query.Kind != kind || recipient.Query.Eligibility != kernel.RecipientVerified || recipient.User.ID != record.UserID || recipient.Identifier.ID != primary.IdentifierID || recipient.Identifier.Version != primary.IdentifierVersion || recipient.Verification.Version != primary.VerificationVersion || recipient.UserAuthorityVersion != original.User.Version || recipient.CredentialAuthorityVersion != original.Credential.Version {
		return deny()
	}
	if err := currentSigninIdentifierAuthority(recipient.IdentifierAuthorityVersion, original.Identifier.Version); err != nil {
		return mfaSigninPrimary{}, err
	}
	return primary, nil
}
