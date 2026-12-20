package postgres

import (
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// NewPasswordTOTPAndOTPRotationExecutor selects completed password/TOTP and
// single-factor verified-email OTP sessions on one native rotation owner,
// alongside the existing ordinary password profile. The OTP deployment,
// namespace and audience must match Execution.Profile; that profile must select
// the native password credential owner used by Sessions. Each source retains
// its own original password/factor or verified-identifier authority. Neither
// method can substitute for the other or renew authentication or absolute expiry.
//
// Phone OTP, magic-link, passkey, secondary OTP, recovery and organization
// variants remain unselected. The existing native authority fences, source CAS,
// digest retirement, audit, lifecycle, receipt and final TOTP checks execute in
// one Work. Construction performs no IO and issues no credential. Install the
// native MFA and rotation migrations first. Borrowed dependency lifetime,
// concurrent-call, exact-reader custody and error semantics match
// NewRotationExecutor. An invalid or conflicting profile returns ErrInvalidInput.
func NewPasswordTOTPAndOTPRotationExecutor(pool *database.Pool, c RotationExecutorConfig, otp OTPAdmissionConfig) (*RotationExecutor, error) {
	profile := c.Execution.Profile
	if profile.AuthenticationMethod != "password" || profile.CredentialKind != identity.CredentialPassword || profile.CredentialOwner != "identity/password" {
		return nil, session.ErrInvalidInput
	}
	executor, err := NewOTPRotationExecutor(pool, c, otp)
	if err != nil {
		return nil, err
	}
	executor.owned.native.rotationPasswordTOTP = true
	return executor, nil
}
