package reference

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

type mfaOTPReplacementState struct {
	manage  *mfapg.FactorUpdateService
	issuer  *otppg.MFAEnrollmentIssuer
	send    *mfapg.OTPEnrollmentSendService
	confirm *mfapg.OTPEnrollmentConfirmationService
}

func composeMFAOTPReplacement(c StoreConfiguration, enrollment *mfaOTPEnrollmentState, config otppg.MFAEnrollmentIssuerConfig, enrollmentPrimary *passwordpg.MFAEnablePrimarySource, activePrimary *sessionpg.PasswordActiveTOTPPrimarySource, management mfapg.FactorUpdateConfig) (*mfaOTPReplacementState, error) {
	manage, err := mfapg.NewOTPFactorUpdateService(enrollment.enable, enrollment.active, management)
	if err != nil {
		return nil, err
	}
	issuer, err := otppg.NewMFAOTPReplacementIssuer(config)
	if err != nil {
		return nil, err
	}
	primary := c.PasswordVerification.Native
	effect, err := sessionpg.NewMFAOTPReplacementSessionEffect(primary.Session, primary.Profile)
	if err != nil {
		return nil, err
	}
	selected := c.MFAOTPEnrollment
	send, err := mfapg.NewOTPEnrollmentSendService(enrollment.enable, mfapg.OTPEnrollmentSendConfig{
		Primary: enrollmentPrimary, Issuance: issuer, AllowedOrigins: selected.AllowedOrigins,
		Replacement: &mfapg.OTPReplacementContinuationConfig{Management: manage, Primary: activePrimary, Sessions: effect},
	})
	if err != nil {
		return nil, err
	}
	confirm, err := mfapg.NewOTPEnrollmentConfirmationService(send, mfapg.OTPEnrollmentConfirmationConfig{
		Primary: enrollmentPrimary, AttemptKeyVersion: selected.AttemptKeyVersion,
	})
	if err != nil {
		return nil, err
	}
	return &mfaOTPReplacementState{manage: manage, issuer: issuer, send: send, confirm: confirm}, nil
}

// MFAOTPFactorReplacement selects native initiation and recovery for a
// same-recipient email OTP successor. Use a fresh OTP action proof and current
// factor version. Initiation leaves the predecessor active. Rename and remove
// continue to use MFAOTPFactorManagement.
func (f FeatureSet) MFAOTPFactorReplacement() (mfa.FactorManagementService, error) {
	owner, err := f.mfaOTPReplacementSelected()
	if err != nil {
		return nil, err
	}
	return owner, nil
}

// MFAOTPReplacementConfirmation selects native sending, confirmation and
// original-result recovery for pending OTP replacements. It neither enrolls
// an ordinary factor nor issues a login session. Calls require readiness.
func (f FeatureSet) MFAOTPReplacementConfirmation() (mfa.OTPCompletionService, error) {
	owner, err := f.mfaOTPReplacementSelected()
	if err != nil {
		return nil, err
	}
	return owner, nil
}

func (f FeatureSet) mfaOTPReplacementSelected() (composedMFAOTPReplacement, error) {
	s := f.state
	if s == nil {
		return composedMFAOTPReplacement{}, identity.InvalidInputError{Field: "reference_mfa_otp_replacement"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.mfaOTPEnrollment == nil {
		return composedMFAOTPReplacement{}, identity.UnavailableError{}
	}
	replacement := s.features.mfaOTPEnrollment.replacement
	if replacement == nil {
		return composedMFAOTPReplacement{}, identity.UnavailableError{}
	}
	return composedMFAOTPReplacement{state: s, owner: replacement}, nil
}

type composedMFAOTPReplacement struct {
	state *storeState
	owner *mfaOTPReplacementState
}

func (f composedMFAOTPReplacement) FactorUpdate(ctx context.Context, q mfa.FactorUpdateRequest) (mfa.FactorUpdateResult, error) {
	if q.Action != mfa.Replace {
		return mfa.FactorUpdateResult{}, identity.InvalidInputError{Field: "reference_mfa_otp_replacement"}
	}
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.FactorUpdateResult{}, err
	}
	defer done()
	return f.owner.manage.FactorUpdate(w, q)
}

func (f composedMFAOTPReplacement) RecoverFactorUpdate(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.FactorUpdateResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.FactorUpdateResult{}, err
	}
	defer done()
	return f.owner.manage.RecoverFactorUpdate(w, q, caller)
}

func (f composedMFAOTPReplacement) OtpSend(ctx context.Context, q mfa.OtpSendRequest) (mfa.OtpSendResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.OtpSendResult{}, err
	}
	defer done()
	return f.owner.send.OtpSend(w, q)
}

func (f composedMFAOTPReplacement) RecoverOtpSend(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.OtpSendResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.OtpSendResult{}, err
	}
	defer done()
	return f.owner.send.RecoverOtpSend(w, q, caller)
}

func (f composedMFAOTPReplacement) OtpVerify(ctx context.Context, q mfa.OtpVerifyRequest) (mfa.OtpVerifyResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.OtpVerifyResult{}, err
	}
	defer done()
	return f.owner.confirm.OtpVerify(w, q)
}

func (f composedMFAOTPReplacement) RecoverOtpVerify(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.OtpVerifyResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.OtpVerifyResult{}, err
	}
	defer done()
	return f.owner.confirm.RecoverOtpVerify(w, q, caller)
}
