package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

type mfaMaterialCleanupState struct {
	selection kernel.UserAnonymizeConsumerSelection
	totp      *mfapg.TOTPActiveStepUpService
	otp       *mfapg.OTPActiveStepUpService
	// securityKey erases signed security-key step-up proofs: the composed
	// step-up, or the retained eraser after the step-up is deselected; nil
	// when the graph has neither.
	securityKey        securityKeyStepUpProofErasure
	replacementOutputs bool
}

func (s *mfaMaterialCleanupState) replacementOutputsEnabled() bool {
	return s.replacementOutputs
}

// securityKeyStepUpProofErasure is the page eraser both the composed
// security-key step-up and its retained eraser provide.
type securityKeyStepUpProofErasure interface {
	EraseUserAnonymizeSecurityKeyVerificationPage(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, kernel.UserAnonymizeConsumerSelection, mfapg.UserAnonymizeSecurityKeyVerificationPage) (mfapg.UserAnonymizeSecurityKeyVerificationPageResult, error)
}

func (s *mfaMaterialCleanupState) bind(totp *mfaEnrollmentState, otp *mfaOTPEnrollmentState, securityKey *mfapg.SecurityKeyActiveStepUpService, retained *mfapg.SecurityKeyStepUpProofEraser) error {
	if s == nil {
		return nil
	}
	if totp == nil || totp.stepup == nil || otp == nil || otp.active == nil || securityKey != nil && retained != nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_mfa_material"}
	}
	s.totp, s.otp = totp.stepup, otp.active
	if securityKey != nil {
		s.securityKey = securityKey
	} else if retained != nil {
		s.securityKey = retained
	}
	return nil
}

// UserAnonymizationMFAMaterialWorker is for trusted Go hosts. It disposes
// selected material under an existing pending account anonymization. Empty
// pages and successful disposals do not acknowledge the whole MFA consumer.
// Only committed progress is returned. After an uncertain commit, retry with
// the same scope and the last confirmed cursor or original command ID.
type UserAnonymizationMFAMaterialWorker struct{ service UserAnonymizationService }

// UserAnonymizationMFAMaterial exposes the explicitly selected material worker.
// Retained history does not expose a worker. Calls require an initialized graph.
func (f FeatureSet) UserAnonymizationMFAMaterial() (*UserAnonymizationMFAMaterialWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.mfaMaterialCleanup == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationMFAMaterialWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// SweepTOTPFactors disposes one bounded page of TOTP factor material.
func (w *UserAnonymizationMFAMaterialWorker) SweepTOTPFactors(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeTOTPFactorPage) (mfapg.UserAnonymizeTOTPFactorPageResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeTOTPFactorPageResult, error) {
		return mfapg.EraseUserAnonymizeTOTPFactorPage(ctx, tx, scope, s.selection, page)
	})
}

// SweepOTPFactors disposes one bounded page of OTP factor material.
func (w *UserAnonymizationMFAMaterialWorker) SweepOTPFactors(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeOTPFactorPage) (mfapg.UserAnonymizeOTPFactorPageResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeOTPFactorPageResult, error) {
		return mfapg.EraseUserAnonymizeOTPFactorPage(ctx, tx, scope, s.selection, page)
	})
}

// SweepTOTPVerification disposes one bounded page of signed TOTP proof material.
func (w *UserAnonymizationMFAMaterialWorker) SweepTOTPVerification(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeTOTPVerificationPage) (mfapg.UserAnonymizeTOTPVerificationPageResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeTOTPVerificationPageResult, error) {
		return s.totp.EraseUserAnonymizeTOTPVerificationPage(ctx, tx, scope, s.selection, page)
	})
}

// SweepOTPVerification disposes one bounded page of signed OTP proof material.
func (w *UserAnonymizationMFAMaterialWorker) SweepOTPVerification(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeOTPVerificationPage) (mfapg.UserAnonymizeOTPVerificationPageResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeOTPVerificationPageResult, error) {
		return s.otp.EraseUserAnonymizeOTPVerificationPage(ctx, tx, scope, s.selection, page)
	})
}

// SweepSecurityKeyVerification disposes one bounded page of signed
// security-key step-up proof material, through the composed step-up or,
// after it is deselected, the retained eraser. A graph with neither has no
// such material and refuses the call.
func (w *UserAnonymizationMFAMaterialWorker) SweepSecurityKeyVerification(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeSecurityKeyVerificationPage) (mfapg.UserAnonymizeSecurityKeyVerificationPageResult, error) {
	return runSelectedMFAMaterialCleanup(ctx, w, scope, func(s *mfaMaterialCleanupState) bool { return s.securityKey != nil },
		func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeSecurityKeyVerificationPageResult, error) {
			return s.securityKey.EraseUserAnonymizeSecurityKeyVerificationPage(ctx, tx, scope, s.selection, page)
		})
}

// SweepRecoveryCodes retires one recovery set and disposes its code digests.
func (w *UserAnonymizationMFAMaterialWorker) SweepRecoveryCodes(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeRecoveryPage) (mfapg.UserAnonymizeRecoveryPageResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeRecoveryPageResult, error) {
		return mfapg.EraseUserAnonymizeRecoveryPage(ctx, tx, scope, s.selection, page)
	})
}

// SweepTOTPEnrollmentOutputs erases retained generated output discovered in
// one bounded page of TOTP factor origins. It does not erase factor material
// or acknowledge MFA. Save the returned cursor only on success.
func (w *UserAnonymizationMFAMaterialWorker) SweepTOTPEnrollmentOutputs(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeTOTPEnrollmentOutputPage) (mfapg.UserAnonymizeEnrollmentOutputPageResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeEnrollmentOutputPageResult, error) {
		return mfapg.EraseUserAnonymizeTOTPEnrollmentOutputPage(ctx, tx, scope, s.selection, page)
	})
}

// SweepOTPEnrollmentOutputs erases retained generated output discovered in
// one bounded page of OTP factor origins. It does not erase factor material
// or acknowledge MFA. Save the returned cursor only on success.
func (w *UserAnonymizationMFAMaterialWorker) SweepOTPEnrollmentOutputs(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeOTPEnrollmentOutputPage) (mfapg.UserAnonymizeEnrollmentOutputPageResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeEnrollmentOutputPageResult, error) {
		return mfapg.EraseUserAnonymizeOTPEnrollmentOutputPage(ctx, tx, scope, s.selection, page)
	})
}

// SweepRecoveryRegenerationOutputs erases retained generated output discovered
// in one bounded page of recovery-set origins. It does not erase code digests
// or acknowledge MFA. Save the returned cursor only on success.
func (w *UserAnonymizationMFAMaterialWorker) SweepRecoveryRegenerationOutputs(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeRecoveryRegenerationOutputPage) (mfapg.UserAnonymizeRecoveryRegenerationOutputPageResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeRecoveryRegenerationOutputPageResult, error) {
		return mfapg.EraseUserAnonymizeRecoveryRegenerationOutputPage(ctx, tx, scope, s.selection, page)
	})
}

// DisposeTOTPEnrollmentOutput erases output of one known original TOTP enrollment.
func (w *UserAnonymizationMFAMaterialWorker) DisposeTOTPEnrollmentOutput(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (kernel.UserAnonymizeTOTPEnrollmentOutputResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (kernel.UserAnonymizeTOTPEnrollmentOutputResult, error) {
		return kernel.StageUserAnonymizeTOTPEnrollmentOutputErasure(ctx, tx, scope, original, kernel.UserAnonymizeTOTPEnrollmentOutputSelection{
			Contract: s.selection.Contract, RetentionPolicyVersion: s.selection.RetentionPolicyVersion,
		})
	})
}

// DisposeOTPEnrollmentOutput erases output of one known original OTP enrollment.
func (w *UserAnonymizationMFAMaterialWorker) DisposeOTPEnrollmentOutput(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (kernel.UserAnonymizeOTPEnrollmentOutputResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (kernel.UserAnonymizeOTPEnrollmentOutputResult, error) {
		return kernel.StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, tx, scope, original, kernel.UserAnonymizeOTPEnrollmentOutputSelection{
			Contract: s.selection.Contract, RetentionPolicyVersion: s.selection.RetentionPolicyVersion,
		})
	})
}

// DisposeRecoveryRegenerationOutput erases output of one known original
// recovery-code regeneration. It does not erase the set's code digests.
func (w *UserAnonymizationMFAMaterialWorker) DisposeRecoveryRegenerationOutput(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (kernel.UserAnonymizeRecoveryRegenerationOutputResult, error) {
	return runMFAMaterialCleanup(ctx, w, scope, func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (kernel.UserAnonymizeRecoveryRegenerationOutputResult, error) {
		return kernel.StageUserAnonymizeRecoveryRegenerationOutputErasure(ctx, tx, scope, original, kernel.UserAnonymizeRecoveryRegenerationOutputSelection{
			Contract: s.selection.Contract, RetentionPolicyVersion: s.selection.RetentionPolicyVersion,
		})
	})
}

func runMFAMaterialCleanup[R any](ctx context.Context, w *UserAnonymizationMFAMaterialWorker, scope kernel.UserAnonymizeCascadeScope,
	stage func(context.Context, pgx.Tx, *mfaMaterialCleanupState) (R, error)) (R, error) {
	return runSelectedMFAMaterialCleanup(ctx, w, scope, nil, stage)
}

func runSelectedMFAMaterialCleanup[R any](ctx context.Context, w *UserAnonymizationMFAMaterialWorker, scope kernel.UserAnonymizeCascadeScope,
	selected func(*mfaMaterialCleanupState) bool,
	stage func(context.Context, pgx.Tx, *mfaMaterialCleanupState) (R, error)) (R, error) {
	if w == nil {
		var zero R
		return zero, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		func(state *userAnonymizationState) bool {
			return state.mfaMaterialCleanup != nil && (selected == nil || selected(state.mfaMaterialCleanup))
		},
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (R, error) {
			return stage(ctx, tx, state.mfaMaterialCleanup)
		})
}

func runSelectedUserAnonymizationCleanup[R any](ctx context.Context, service UserAnonymizationService, scope kernel.UserAnonymizeCascadeScope,
	selected func(*userAnonymizationState) bool,
	stage func(context.Context, pgx.Tx, *userAnonymizationState) (R, error)) (R, error) {
	var zero R
	call, release, state, err := service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer release()
	if !selected(state) {
		return zero, identity.UnavailableError{}
	}
	call, cancel := context.WithTimeout(call, 5*time.Second)
	defer cancel()
	tx, err := service.state.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, checkFailure(call, err)
	}
	defer func() {
		cleanup, finish := context.WithTimeout(context.WithoutCancel(call), time.Second)
		defer finish()
		_ = tx.Rollback(cleanup)
	}()
	result, err := stage(call, tx, state)
	if err != nil {
		switch err.(type) {
		case identity.InvalidInputError, identity.ConflictError, identity.ForbiddenError, identity.UnavailableError,
			identity.CancelledError, identity.DeadlineExceededError:
			return zero, err
		default:
			return zero, checkFailure(call, err)
		}
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if err := tx.Commit(call); err != nil {
		return zero, identity.UnavailableError{}
	}
	return result, nil
}
