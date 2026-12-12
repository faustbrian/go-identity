package postgres

import database "github.com/faustbrian/go-postgres"

// NewPhoneOTPRotationExecutor selects the exact single-factor verified-phone
// OTP owner profile used by Sessions. Deployment, namespace and audience must
// match Execution.Profile. Original OTP provenance, remember choice and absolute
// lifetime are preserved; no new SMS challenge or stronger authentication is
// created. Email OTP, magic-link, MFA, organization and passkey rotation remain
// unselected. The existing verified-credential behavior remains unchanged.
//
// Construction performs no IO. Borrowed dependencies, exact reader custody,
// migration requirements and concurrent-call behavior match NewRotationExecutor.
// Use NewSelectedSingleFactorRotationExecutorWithPhoneOTP to compose additional methods.
func NewPhoneOTPRotationExecutor(pool *database.Pool, c RotationExecutorConfig, profile OTPAdmissionConfig) (*RotationExecutor, error) {
	return NewSelectedSingleFactorRotationExecutorWithPhoneOTP(pool, c, SelectedSingleFactorRotationProfiles{}, profile)
}

// NewSelectedSingleFactorRotationExecutorWithPhoneOTP adds the exact verified-phone
// OTP profile to the existing selected single-factor methods. Empty profiles
// selects phone OTP alone; existing profiles.OTP still selects email OTP only.
// The phone profile must be complete and match Execution.Profile's deployment,
// namespace and audience; invalid phone selection cannot fall back to another
// method. Profiles are copied at construction. No selection enables MFA or an
// organization variant, issues a challenge, or strengthens authentication.
//
// Construction performs no IO. Borrowed dependencies, exact reader custody,
// migrations and concurrency semantics match NewSelectedSingleFactorRotationExecutor.
func NewSelectedSingleFactorRotationExecutorWithPhoneOTP(pool *database.Pool, c RotationExecutorConfig, profiles SelectedSingleFactorRotationProfiles, phone OTPAdmissionConfig) (*RotationExecutor, error) {
	return newSelectedSingleFactorRotationExecutor(pool, c, profiles, &phone)
}
