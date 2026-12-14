package postgres

import (
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// OriginalOAuthSessionAdmission derives the exact directory, OAuth-owned
// provider credential and authorization expectations of an original
// single-factor OAuth session. It requires the retained known-empty factor
// scope, the same tenant and user actor, and the selected policy and audience.
// A command target never substitutes for the original provider credential.
//
// This pure projection does not authenticate possession, select a linked
// account, check live authority or prove fresh reauthentication. A consuming
// owner must separately authenticate possession and fence this exact original
// session and family, provider account and configuration, factor generation,
// directory and policy on the primary before protected effects. Invalid or
// unsupported profiles return zero expectations and a redacted Forbidden.
func OriginalOAuthSessionAdmission(profile IdentifierAdmissionConfig, record session.Session, b identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	deny := func() (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	spec, err := record.Bindings()
	if err != nil || profile.AuthenticationMethod != "oauth" || profile.CredentialKind != identity.CredentialProvider || profile.CredentialOwner != "identity/oauth" || record.MFAAuthentication() != (session.MFAAuthentication{}) {
		return deny()
	}
	vector, err := spec.Authority.Bindings()
	key, e := mfapg.FactorAuthorityKey(spec.TenantID, spec.UserID)
	if err != nil || e != nil || !vector.Factor.Present || vector.Factor.Binding.ScopeKey != key || vector.Factor.Binding.Version == 0 {
		return deny()
	}
	return credentialSessionAdmissionBindings(profile, record, b, spec.SessionID, spec.Version, vector.Factor, session.OptionalAuthorityBinding{}, auth.AssuranceSingleFactor)
}
