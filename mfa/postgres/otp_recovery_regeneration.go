package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// NewOTPRecoveryRegenerationService explicitly selects fresh confirmed email-OTP
// evidence for whole-set recovery replacement. Both services must share their
// original native enrollment owner, and stepup must explicitly allow
// identity.mfa.recovery-regenerate. It borrows all owners and performs no IO.
// Install OTPRecoveryRegenerationMigrationSource and the existing recovery and
// session-effect histories before use. Default TOTP and OTP profiles are unchanged.
func NewOTPRecoveryRegenerationService(enrollment *OTPEnrollmentService, stepup *OTPActiveStepUpService, c RecoveryRegenerationConfig) (*RecoveryRegenerationService, error) {
	if enrollment == nil || enrollment.engine == nil || enrollment.engine.state == nil || stepup == nil || stepup.state == nil {
		return nil, invalidAuthority()
	}
	shared := enrollment.engine.state()
	if shared == nil || shared.method != "otp" || stepup.state.shared != shared || !stepup.state.allows("identity.mfa.recovery-regenerate") || len(stepup.state.config.VerificationKeys) > 32 {
		return nil, invalidAuthority()
	}
	return configureRecoveryRegeneration(&recoveryRegenerationState{shared: shared, otp: stepup.state, config: c})
}

func (s *recoveryRegenerationState) evidenceProfile() factorMutationEvidence {
	if s.otp != nil {
		c := s.otp.config
		return factorMutationEvidence{c.Issuer, c.Environment, c.Audience, c.AllowedOrigins, c.VerificationKeys, s.otp.identity}
	}
	c := s.stepup.config
	return factorMutationEvidence{c.Issuer, c.Environment, c.Audience, c.AllowedOrigins, c.VerificationKeys, s.stepup.identity}
}
func (s *recoveryRegenerationState) method() string {
	if s.otp != nil {
		return "otp"
	}
	return "totp"
}
func (s *recoveryRegenerationState) proofTable() string {
	if s.otp != nil {
		return "identity_mfa.otp_factor_verifications"
	}
	return "identity_mfa.factor_verifications"
}
func (s *recoveryRegenerationState) encodeRecord(r factorVerificationRecord) ([]byte, error) {
	if s.otp != nil {
		return encodeOTPFactorVerificationRecord(r)
	}
	return encodeFactorVerificationRecord(r)
}
func (s *recoveryRegenerationState) requireFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, user identity.UserID, r factorVerificationRecord, advance bool) error {
	v := r.FactorAuthorityVersion
	if advance {
		v++
	}
	if s.otp != nil {
		return RequireOTPSessionFactor(ctx, w, owner, user, r.Original.CredentialID, OTPSessionFactorState{EnrollmentVersion: r.Original.CredentialVersion, AuthorityVersion: v})
	}
	return RequireTOTPSessionFactor(ctx, w, owner, user, r.Original.CredentialID, TOTPSessionFactorState{EnrollmentVersion: r.Original.CredentialVersion, AuthorityVersion: v})
}

// The real session primary also fences its original OTP factor. Admit only
// this concrete selected regeneration phase, not another same-named contributor
// or an unselected default OTP service claiming the operation's metadata.
func nativeOTPRegenerationSessionFactorConsumer(owner kernel.FeatureExecutionContributor, b identity.CommandBinding, f kernel.FeatureRegistration, user identity.UserID, factorID string, expected OTPSessionFactorState) bool {
	p, ok := owner.(*recoveryRegenerationPhase)
	if !ok || p == nil || p.state == nil || p.state.otp == nil || !p.state.otp.allows("identity.mfa.recovery-regenerate") || p.input == nil || b != p.input.Binding || b.ValidateFor(recoveryRegenerationOperation()) != nil || b.UserID != user || b.RecordID != string(user) || f.Operation != recoveryRegenerationOperation() || f.Contributor != p.Descriptor() {
		return false
	}
	r := p.input.Record
	return r.Original.CredentialID == factorID && r.Original.CredentialVersion == expected.EnrollmentVersion && (expected.AuthorityVersion == r.FactorAuthorityVersion || r.FactorAuthorityVersion != ^uint64(0) && expected.AuthorityVersion == r.FactorAuthorityVersion+1)
}
