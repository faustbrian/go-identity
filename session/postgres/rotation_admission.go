package postgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type rotationRecordAuthority struct {
	directory  kernel.DirectoryAuthorityAdmission
	credential *kernel.CredentialAdmission
	identifier *kernel.VerifiedIdentifierAdmission
	policy     kernel.UserAuthorizationAdmission
	passkey    bool
}

// Rotation preserves the original method's authority rather than substituting
// a password credential for email possession. The native reader and revocation
// owner use these same exact verified-identifier and security-epoch bindings.
func (r *Repository) rotationRecordAdmission(record session.Session, b identity.CommandBinding) (rotationRecordAuthority, error) {
	deny := func() (rotationRecordAuthority, error) { return rotationRecordAuthority{}, identity.ForbiddenError{} }
	s, err := record.Bindings()
	if r == nil || r.issueAdmission == nil || err != nil || s.TenantID != b.TenantID || s.UserID != b.UserID || s.SessionID != b.RecordID || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(s.UserID) {
		return deny()
	}
	if s.Authentication.Kind == session.AuthenticationVerified {
		if s.Authentication.Proof.Method == "passkey" {
			if r.rotationPasskey == nil || nilIssueDependency(r.rotationPasskey.authority) {
				return deny()
			}
			directory, credential, policy, err := passkeySessionAdmission(r.rotationPasskey.profile, record, b)
			if err != nil {
				return rotationRecordAuthority{}, err
			}
			return rotationRecordAuthority{directory: directory, credential: &credential, policy: policy, passkey: true}, nil
		}
		directory, credential, policy, err := sessionAdmissionBindings(IdentifierAdmissionConfig(*r.issueAdmission), record, b, s.SessionID, s.Version)
		if err != nil {
			return rotationRecordAuthority{}, err
		}
		return rotationRecordAuthority{directory: directory, credential: &credential, policy: policy}, nil
	}
	if s.Authentication.Kind == session.AuthenticationOTP {
		if r.rotationOTP == nil || record.MFAAuthentication() != (session.MFAAuthentication{}) {
			return deny()
		}
		query, scope, err := otpSessionAdmission(*r.rotationOTP, record)
		p, proofErr := record.OTPAuthentication().Bindings()
		if err != nil || proofErr != nil || p.IdentifierKind != identity.IdentifierEmail {
			return deny()
		}
		a, _ := s.Authority.Bindings()
		identifier := kernel.VerifiedIdentifierAdmission{IdentifierID: p.IdentifierID, Kind: p.IdentifierKind, IdentifierVersion: p.IdentifierVersion, VerificationVersion: p.VerificationVersion, User: kernel.UserAuthorityAdmission{UserAuthorityVersion: a.User.Version, IdentifierAuthorityVersion: a.Identifier.Version, CredentialAuthorityVersion: a.Credential.Version}}
		return rotationRecordAuthority{directory: kernel.DirectoryAuthorityAdmission{Query: query, GlobalVersion: a.Global.Version, TenantVersion: a.Tenant.Version}, identifier: &identifier, policy: kernel.UserAuthorizationAdmission{Scope: scope, Version: a.Authorization.Version}}, nil
	}
	if s.Authentication.Kind != session.AuthenticationMagicLink || r.rotationMagicLink == nil || record.MFAAuthentication() != (session.MFAAuthentication{}) {
		return deny()
	}
	query, scope, err := magicLinkSessionAdmission(*r.rotationMagicLink, record)
	if err != nil {
		return deny()
	}
	a, _ := s.Authority.Bindings()
	p, _ := record.MagicLinkAuthentication().Bindings()
	identifier := kernel.VerifiedIdentifierAdmission{IdentifierID: p.IdentifierID, Kind: identity.IdentifierEmail, IdentifierVersion: p.IdentifierVersion, VerificationVersion: p.VerificationVersion, User: kernel.UserAuthorityAdmission{UserAuthorityVersion: a.User.Version, IdentifierAuthorityVersion: a.Identifier.Version, CredentialAuthorityVersion: a.Credential.Version}}
	return rotationRecordAuthority{directory: kernel.DirectoryAuthorityAdmission{Query: query, GlobalVersion: a.Global.Version, TenantVersion: a.Tenant.Version}, identifier: &identifier, policy: kernel.UserAuthorizationAdmission{Scope: scope, Version: a.Authorization.Version}}, nil
}
