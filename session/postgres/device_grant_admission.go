package postgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// OriginalDeviceGrantAdmission derives the approved human source's exact owner
// expectations while preserving a device-token command's actual client actor
// and anonymous-flow identity. Only the closed native-device-v1 password profile
// is supported. The complete original session must be frozen in the native
// command and matched to its locked approved grant, including source user.
//
// This pure mapping grants no authentication, consent, permission or renewed
// freshness. The native owner must require current directory authority and
// Work.RequireOAuthDeviceGrantSource in its sole transaction, compare current
// client/grant/consent authority and preserve every original deadline. Browser
// approval still uses OriginalSessionAdmission, real possession and CSRF.
// Invalid, foreign or unsupported input returns zero expectations and Forbidden.
// Concurrent immutable use is safe; no IO or resource ownership is introduced.
func OriginalDeviceGrantAdmission(profile IdentifierAdmissionConfig, original session.Session, binding identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	return originalDeviceSourceAdmission(profile, original, binding, "identity.oauth-server.device-token")
}

// OriginalDeviceIssuanceAdmission maps an authenticated issuance session to
// its identity owner expectations without changing the client or anonymous
// device command. The device-authorize purpose is separate from the approved
// grant needed at polling: this mapping does not establish approval, consent
// or fresh authority. The native caller must check the original session and
// its deadline in the same Work using RequireOAuthDeviceIssuanceSource.
func OriginalDeviceIssuanceAdmission(profile IdentifierAdmissionConfig, original session.Session, binding identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	return originalDeviceSourceAdmission(profile, original, binding, "identity.oauth-server.device-authorize")
}

func originalDeviceSourceAdmission(profile IdentifierAdmissionConfig, original session.Session, binding identity.CommandBinding, purpose string) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	deny := func() (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	s, lookup, ok := deviceSourceLookup(profile, original, binding, purpose)
	if !ok {
		return deny()
	}
	return sessionAdmissionBindings(profile, original, lookup, s.SessionID, s.Version)
}

// OriginalMFADeviceGrantAdmission is OriginalDeviceGrantAdmission for an
// approved source session that completed password/MFA with TOTP, OTP or a
// security key. It derives the same client-preserving expectations, plus the
// session's factor-authority generation; a single-factor, recovery-code,
// organization or passkey source denies. The native owner must still fence the
// source's original factor in the same Work.
func OriginalMFADeviceGrantAdmission(profile IdentifierAdmissionConfig, original session.Session, binding identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	return originalMFADeviceSourceAdmission(profile, original, binding, "identity.oauth-server.device-token")
}

// OriginalMFADeviceIssuanceAdmission is OriginalDeviceIssuanceAdmission for an
// issuance session that completed password/MFA with TOTP, OTP or a security
// key; every other source denies, as for OriginalMFADeviceGrantAdmission.
func OriginalMFADeviceIssuanceAdmission(profile IdentifierAdmissionConfig, original session.Session, binding identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	return originalMFADeviceSourceAdmission(profile, original, binding, "identity.oauth-server.device-authorize")
}

func originalMFADeviceSourceAdmission(profile IdentifierAdmissionConfig, original session.Session, binding identity.CommandBinding, purpose string) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	deny := func() (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	s, lookup, ok := deviceSourceLookup(profile, original, binding, purpose)
	if !ok {
		return deny()
	}
	factor, err := original.MFAAuthentication().Bindings()
	if err != nil {
		return deny()
	}
	// A recovery code never meets the issuer's factor policy, so a device
	// grant cannot rest on a session completed with one.
	switch factor.Method {
	case "totp", "otp", "security-key":
	default:
		return deny()
	}
	directory, credential, policy, err := passwordMFASessionAdmissionMethod(profile, original, lookup, s.SessionID, s.Version, factor.Method)
	if err != nil {
		return deny()
	}
	return directory, credential, policy, nil
}

// deviceSourceLookup validates a device command against its frozen source and
// returns the source bindings and the owner lookup binding.
func deviceSourceLookup(profile IdentifierAdmissionConfig, original session.Session, binding identity.CommandBinding, purpose string) (session.SessionSpec, identity.CommandBinding, bool) {
	op := identity.FeatureOperation{Owner: "oauth-server/device", OperationID: purpose, SchemaID: purpose + ".native-device-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	s, err := original.Bindings()
	if err != nil || binding.ValidateFor(op) != nil || binding.ActorKind != authorization.SubjectServiceAccount || binding.UserID != "" || binding.AnonymousFlowID != binding.RecordID || s.TenantID != binding.TenantID || profile.CredentialKind != identity.CredentialPassword || profile.CredentialOwner != "identity/password" || profile.AuthenticationMethod != "password" {
		return session.SessionSpec{}, identity.CommandBinding{}, false
	}
	// Only the existing owner's pure scope-key validator sees this local lookup
	// key. No command is constructed or relabeled; the caller's binding, native
	// command identity, audit actor and recovery scope remain client-owned.
	lookup := binding
	lookup.UserID, lookup.ActorID, lookup.ActorKind, lookup.AnonymousFlowID = s.UserID, identity.ActorID(s.UserID), authorization.SubjectUser, ""
	return s, lookup, true
}
