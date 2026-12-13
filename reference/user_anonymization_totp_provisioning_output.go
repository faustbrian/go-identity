package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// TOTPProvisioningOutputCleanupConfiguration selects bounded disposal of native
// TOTP provisioning URI output under an existing anonymization cascade.
type TOTPProvisioningOutputCleanupConfiguration struct {
	// Enable exposes the trusted Go worker after initialization. False retains
	// and validates the selected history without enabling dispatch.
	Enable bool
	// UseInstalledHistory validates the caller's existing native URI output
	// disposition history instead of appending the Reference-managed suffix.
	// Keep this choice unchanged after applying that suffix.
	UseInstalledHistory bool
}

// ComposeStoresWithTOTPProvisioningOutputCleanup selects an additional trusted
// Go cleanup workflow, not an HTTP endpoint, automatic worker or scheduler.
// It requires the native TOTP enrollment and anonymization owners, not OTP
// enrollment, replacement history or the mixed MFA material worker. Apply the
// selected native history and upgrade terminal replay readers before disposal.
// Construction performs no I/O or migration work.
func ComposeStoresWithTOTPProvisioningOutputCleanup(c StoreConfiguration, d ReferenceDependencies, selected TOTPProvisioningOutputCleanupConfiguration) (StoreSet, error) {
	if c.UserAnonymization == nil || c.MFAEnrollment == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_user_anonymization_totp_provisioning_output"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{totpProvisioningOutputCleanup: &selected})
}

// UserAnonymizationTOTPProvisioningOutputWorker borrows an initialized graph
// for explicitly selected trusted Go dispatch. It mounts no route or job.
type UserAnonymizationTOTPProvisioningOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationTOTPProvisioningOutputs exposes the explicitly enabled URI
// output worker. Default or retained history never enables dispatch, and a
// closed or uncomposed graph cannot supply a worker.
func (f FeatureSet) UserAnonymizationTOTPProvisioningOutputs() (*UserAnonymizationTOTPProvisioningOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || !graph.userAnonymization.totpProvisioningOutputCleanupEnabled() {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationTOTPProvisioningOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep commits one bounded retained TOTP factor prefix, disposing only native
// provisioning URI output with exact reveal-command attribution. Start with an
// empty native page cursor; save the returned cursor only on success. A hold
// reveals no progress. Unknown historical reveal attribution fails closed.
// Errors, including uncertain commit, return no progress; retry with the same
// scope and last confirmed cursor. This neither acknowledges MFA nor disposes
// factor, enrollment, replacement or recovery-code material.
func (w *UserAnonymizationTOTPProvisioningOutputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeTOTPURIOutputPage) (mfapg.UserAnonymizeTOTPURIOutputPageResult, error) {
	if w == nil {
		return mfapg.UserAnonymizeTOTPURIOutputPageResult{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		(*userAnonymizationState).totpProvisioningOutputCleanupEnabled,
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (mfapg.UserAnonymizeTOTPURIOutputPageResult, error) {
			return mfapg.EraseUserAnonymizeTOTPURIOutputPage(ctx, tx, scope, state.totpProvisioningOutputSelection, page)
		})
}

func (s *userAnonymizationState) totpProvisioningOutputCleanupEnabled() bool {
	return s != nil && s.totpProvisioningOutputCleanup != nil && s.totpProvisioningOutputCleanup.Enable
}
