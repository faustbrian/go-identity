package postgres

import (
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// OriginalMagicLinkSessionAdmission derives the exact original directory,
// verified email and user-policy expectations of a single-factor magic-link
// session for the command's same tenant, user and user actor. Profile is trusted
// native composition, not request input. Password, OTP, completed MFA,
// organization and passkey records deny. No persistent credential is invented;
// OriginalSessionAdmission and OriginalOTPSessionAdmission remain unchanged.
//
// This pure derivation does not authenticate a bearer, verify grant consumption
// or check live authority, revocation or expiry. Before reservation, the consumer
// must authenticate the separately supplied bearer through the native magic-link
// session service and freeze that same complete original record into its
// server-owned command using the existing original-session codec. In protected
// Work it must RequireActiveDirectoryAuthority, RequireVerifiedIdentifier,
// RequireActiveUserAuthorization and RequireSession for these original values,
// preserving the original grant/identifier provenance. The consumer must also
// enforce its action's CSRF/proof requirements and recheck time after waits and
// before commit. Neither these expectations nor historical grant metadata grants
// mutation authority; grant expiry is not a new session-validity deadline.
//
// No IO, Work call, mutation, clock read or freshness renewal occurs. Invalid
// input returns zero expectations and redacted Forbidden. Immutable concurrent
// reads are safe; the trusted profile must not be mutated concurrently.
func OriginalMagicLinkSessionAdmission(profile MagicLinkAdmissionConfig, original session.Session, binding identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.VerifiedIdentifierAdmission, kernel.UserAuthorizationAdmission, error) {
	deny := func() (kernel.DirectoryAuthorityAdmission, kernel.VerifiedIdentifierAdmission, kernel.UserAuthorizationAdmission, error) {
		return kernel.DirectoryAuthorityAdmission{}, kernel.VerifiedIdentifierAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	spec, err := original.Bindings()
	if err != nil {
		return deny()
	}
	if spec.TenantID != binding.TenantID || spec.UserID != binding.UserID {
		return deny()
	}
	if binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(spec.UserID) {
		return deny()
	}
	if original.MFAAuthentication() != (session.MFAAuthentication{}) {
		return deny()
	}
	query, scope, err := magicLinkSessionAdmission(profile, original)
	if err != nil {
		return deny()
	}
	vector, _ := spec.Authority.Bindings()
	metadata, _ := original.MagicLinkAuthentication().Bindings()
	identifier := kernel.VerifiedIdentifierAdmission{
		IdentifierID: metadata.IdentifierID, Kind: identity.IdentifierEmail,
		IdentifierVersion: metadata.IdentifierVersion, VerificationVersion: metadata.VerificationVersion,
		User: kernel.UserAuthorityAdmission{UserAuthorityVersion: vector.User.Version, IdentifierAuthorityVersion: vector.Identifier.Version, CredentialAuthorityVersion: vector.Credential.Version},
	}
	directory := kernel.DirectoryAuthorityAdmission{Query: query, GlobalVersion: vector.Global.Version, TenantVersion: vector.Tenant.Version}
	policy := kernel.UserAuthorizationAdmission{Scope: scope, Version: vector.Authorization.Version}
	return directory, identifier, policy, nil
}
