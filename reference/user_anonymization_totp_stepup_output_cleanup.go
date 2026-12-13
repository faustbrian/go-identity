package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// TOTPStepUpOutputCleanupConfiguration selects bounded disposal of retained
// authenticated TOTP step-up preparation under an admitted cascade.
type TOTPStepUpOutputCleanupConfiguration struct {
	// Enable permits trusted Go dispatch after initialization. False retains
	// and verifies the selected history without activating cleanup.
	Enable bool
	// UseInstalledHistory verifies caller-managed native history rather than
	// adding Reference-managed steps. Keep the history choice after installation.
	UseInstalledHistory bool
}

// ComposeStoresWithTOTPStepUpOutputCleanup selects cleanup only when the native
// authenticated step-up producer and anonymization are both configured. It
// does not mount HTTP, run migrations, or start a scheduler.
func ComposeStoresWithTOTPStepUpOutputCleanup(c StoreConfiguration, d ReferenceDependencies, selected TOTPStepUpOutputCleanupConfiguration) (StoreSet, error) {
	if c.UserAnonymization == nil || c.MFAEnrollment == nil || c.MFAEnrollment.ActiveStepUp == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_user_anonymization_totp_stepup_output"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{totpStepUpOutputCleanup: &selected})
}

// UserAnonymizationTOTPStepUpOutputWorker borrows the initialized primary graph.
type UserAnonymizationTOTPStepUpOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationTOTPStepUpOutputs exposes only explicitly enabled dispatch.
func (f FeatureSet) UserAnonymizationTOTPStepUpOutputs() (*UserAnonymizationTOTPStepUpOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || !graph.userAnonymization.totpStepUpOutputCleanupEnabled() {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationTOTPStepUpOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep commits one bounded page of retained proof origins without caller-
// supplied command IDs. Start with an empty cursor and retain the next cursor
// only on success. A hold or error returns no progress; retry from the last
// confirmed cursor after an uncertain commit. This does not erase signed
// proofs, revoke factors, acknowledge MFA or complete the cascade.
func (w *UserAnonymizationTOTPStepUpOutputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeTOTPStepUpOutputPage) (mfapg.UserAnonymizeTOTPStepUpOutputPageResult, error) {
	if w == nil {
		return mfapg.UserAnonymizeTOTPStepUpOutputPageResult{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		(*userAnonymizationState).totpStepUpOutputCleanupEnabled,
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (mfapg.UserAnonymizeTOTPStepUpOutputPageResult, error) {
			return mfapg.EraseUserAnonymizeTOTPStepUpOutputPage(ctx, tx, scope, state.totpStepUpOutputSelection, page)
		})
}

func (s *userAnonymizationState) totpStepUpOutputCleanupEnabled() bool {
	return s != nil && s.totpStepUpOutputCleanup != nil && s.totpStepUpOutputCleanup.Enable
}
