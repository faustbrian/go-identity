package postgres

import (
	"context"

	authentication "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// OriginalOrganizationMFAPasswordSessionAdmission derives the exact original
// directory, password and user-policy expectations of a completed password/MFA
// bearer session without dropping its selected organization. Selected and
// explicitly unselected records are both supported. A password primary
// completed with TOTP, OTP or a security key is admitted; recovery-code
// completions, single-factor, passkey, OAuth, trusted-device and cookie-bound
// selected records deny. OTP and security-key sessions select an organization
// once OrganizationMFAPasswordFactorRecordMigrationSource is installed; before
// it, storage lets them only clear one.
//
// It retains the password-primary linkage and the original factor authority
// dimension. The caller must authenticate possession, fence this same
// session/family, call RequireOrganizationMFAPasswordSessionFactor and require
// the original organization through its native owner in the same protected
// Work. No IO, permission decision or freshness renewal occurs; invalid input
// returns zero expectations and Forbidden. Immutable reads are concurrency-safe.
func OriginalOrganizationMFAPasswordSessionAdmission(profile IdentifierAdmissionConfig, original session.Session, binding identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	deny := func() (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	s, err := original.Bindings()
	m, me := original.MFAAuthentication().Bindings()
	if err != nil || me != nil || !sessionOwnedMFAMethod(m.Method) || profile.AuthenticationMethod != "password" || profile.CredentialKind != identity.CredentialPassword || profile.CredentialOwner != "identity/password" || s.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || string(m.PrimaryCommandID) != string(s.Authentication.Proof.ID) {
		return deny()
	}
	vector, err := s.Authority.Bindings()
	if err != nil || vector.Passkey.Present {
		return deny()
	}
	if vector.Organization.Present {
		if _, err := original.CSRFState().Bindings(); err == nil {
			return deny()
		}
	}
	key, err := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		return deny()
	}
	factor := session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: key, Version: m.FactorAuthorityVersion}}
	return credentialSessionAdmissionBindingsWithOrganization(profile, original, binding, s.SessionID, s.Version, factor, session.OptionalAuthorityBinding{}, vector.Organization, authentication.AssuranceSingleFactor)
}

// RequireOrganizationMFAPasswordSessionFactor fences the original TOTP, OTP or
// security-key factor of a password/MFA session in protected Work: its exact
// factor ID, enrollment and account-wide factor generation. The Work must be that session's own
// organization selection. A reset, disable, re-enrollment or generation change
// denies, as do other factor methods and records without a password primary.
func RequireOrganizationMFAPasswordSessionFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, original session.Session) error {
	s, err := original.Bindings()
	m, me := original.MFAAuthentication().Bindings()
	if ctx == nil || owner == nil || err != nil || me != nil || !sessionOwnedMFAMethod(m.Method) || s.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose {
		return identity.ForbiddenError{}
	}
	b, _, _, err := w.FeatureScope(owner)
	if err != nil || !organizationSelectionFactorScope(b, s) {
		return identity.ForbiddenError{}
	}
	return requireSessionMFAFactor(ctx, w, owner, s.UserID, m)
}

// organizationSelectionFactorScope reports Work bound to the session itself:
// its record, tenant and user.
func organizationSelectionFactorScope(b identity.CommandBinding, s session.SessionSpec) bool {
	return b.RecordID != "" && b.RecordID == s.SessionID && b.TenantID == s.TenantID && b.UserID == s.UserID
}
