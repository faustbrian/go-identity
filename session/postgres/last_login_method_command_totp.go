package postgres

import (
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// NewPasswordTOTPLastLoginMethodPreferenceExecutor adds current password/MFA
// browser sessions completed with TOTP, OTP or a security key to the ordinary
// password preference owner. It retains the exact primary reader, cookie/CSRF
// custody, namespace, policy and original command transaction. The confirmed
// factor and factor authority are fenced through that factor's own fence
// alongside the original password, directory and user authorization; no factor
// freshness or authentication is issued. Other MFA methods remain unselected.
// Construction performs no I/O and borrows the configured pool and dependencies.
// The ordinary constructor continues to reject all MFA sources.
func NewPasswordTOTPLastLoginMethodPreferenceExecutor(pool *database.Pool, config LastLoginMethodPreferenceExecutorConfig) (*LastLoginMethodPreferenceExecutor, error) {
	executor, err := NewLastLoginMethodPreferenceExecutor(pool, config)
	if err != nil {
		return nil, err
	}
	executor.passwordTOTP = true
	return executor, nil
}

func (e *LastLoginMethodPreferenceExecutor) sourceAdmission(record session.Session, binding identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	source, err := record.Bindings()
	if err != nil {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, err
	}
	profile := IdentifierAdmissionConfig(e.execution.Profile)
	if e.passwordTOTP && source.Authentication.Kind == session.AuthenticationTrustedDevice {
		// A remembered-device password session: its original TOTP factor is
		// fenced in Work beside the password primary.
		return trustedDevicePasswordSessionAdmission(profile, record, binding)
	}
	if e.passwordTOTP && record.MFAAuthentication() != (session.MFAAuthentication{}) {
		m, err := record.MFAAuthentication().Bindings()
		if err != nil || !sessionOwnedMFAMethod(m.Method) {
			return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, session.ErrUnauthenticated
		}
		return passwordMFASessionAdmissionMethod(profile, record, binding, source.SessionID, source.Version, m.Method)
	}
	return sessionAdmissionBindings(profile, record, binding, source.SessionID, source.Version)
}
