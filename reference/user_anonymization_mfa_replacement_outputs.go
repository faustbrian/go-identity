package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// MFAReplacementOutputCleanupConfiguration selects trusted, bounded discovery
// of native replacement output for an admitted anonymization cascade.
type MFAReplacementOutputCleanupConfiguration struct {
	// Enable makes the replacement-output sweep methods available after
	// initialization. False retains and validates the selected history.
	Enable bool
	// UseInstalledOutputHistory keeps a caller's existing native replacement
	// output histories instead of planning additional marker migrations.
	// Initialization still checks their physical guards and validated shape.
	// Never change this choice after applying the Reference-managed suffix.
	UseInstalledOutputHistory bool
}

// ComposeStoresWithMFAReplacementOutputCleanup selects an additional trusted
// Go cleanup workflow, not an HTTP endpoint or a scheduler. Keep both native
// replacement histories and the existing MFA material cleanup history selected.
// Apply the selected history before enabling sweeps and upgrade readers
// before erasing output. Construction does no I/O or migration work.
func ComposeStoresWithMFAReplacementOutputCleanup(c StoreConfiguration, d ReferenceDependencies, selected MFAReplacementOutputCleanupConfiguration) (StoreSet, error) {
	n := c.UserAnonymization
	totp, otp := c.MFAEnrollment, c.MFAOTPEnrollment
	if n == nil || (!n.EnableMFAMaterialCleanup && !n.RetainMFAMaterialCleanupHistory) ||
		(selected.Enable && !n.EnableMFAMaterialCleanup) ||
		totp == nil || totp.ActiveStepUp == nil || totp.FactorManagement == nil || totp.FactorManagement.Replacement == nil ||
		otp == nil || otp.ActiveStepUp == nil || otp.ActiveStepUp.FactorManagement == nil || otp.ActiveStepUp.FactorManagement.Replacement == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_user_anonymization_mfa_replacement_outputs"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{mfaReplacementOutputCleanup: &selected})
}

// SweepTOTPReplacementOutputs commits a bounded page of the admitted
// subject's native TOTP replacement output. It does not take original command
// IDs and never acknowledges the MFA consumer. Use an empty initial cursor;
// on an uncertain commit retry from the last confirmed cursor.
func (w *UserAnonymizationMFAMaterialWorker) SweepTOTPReplacementOutputs(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeTOTPReplacementOutputPage) (mfapg.UserAnonymizeReplacementOutputPageResult, error) {
	return runSelectedMFAMaterialCleanup(ctx, w, scope, (*mfaMaterialCleanupState).replacementOutputsEnabled,
		func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeReplacementOutputPageResult, error) {
			return mfapg.EraseUserAnonymizeTOTPReplacementOutputPage(ctx, tx, scope, s.selection, page)
		})
}

// SweepOTPReplacementOutputs is the method-specific OTP counterpart to
// SweepTOTPReplacementOutputs. Results are committed page progress, not
// evidence that MFA cleanup or anonymization has completed.
func (w *UserAnonymizationMFAMaterialWorker) SweepOTPReplacementOutputs(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeOTPReplacementOutputPage) (mfapg.UserAnonymizeReplacementOutputPageResult, error) {
	return runSelectedMFAMaterialCleanup(ctx, w, scope, (*mfaMaterialCleanupState).replacementOutputsEnabled,
		func(ctx context.Context, tx pgx.Tx, s *mfaMaterialCleanupState) (mfapg.UserAnonymizeReplacementOutputPageResult, error) {
			return mfapg.EraseUserAnonymizeOTPReplacementOutputPage(ctx, tx, scope, s.selection, page)
		})
}
