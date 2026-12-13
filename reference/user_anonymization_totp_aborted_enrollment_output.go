package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// TOTPAbortedEnrollmentOutputCleanupConfiguration selects cleanup of retained
// output from an exact, attached, denied native TOTP enrollment.
type TOTPAbortedEnrollmentOutputCleanupConfiguration struct {
	// Enable exposes trusted Go dispatch. False retains and verifies the history.
	Enable bool
	// UseInstalledHistory verifies caller-managed native history instead of
	// adding Reference-managed steps. Keep the history choice after installation.
	UseInstalledHistory bool
}

// ComposeStoresWithTOTPAbortedEnrollmentOutputCleanup selects the native TOTP
// owner and anonymization admission. Apply the selected history and upgrade
// terminal replay readers before use. This does not add HTTP or schedule work.
func ComposeStoresWithTOTPAbortedEnrollmentOutputCleanup(c StoreConfiguration, d ReferenceDependencies, selected TOTPAbortedEnrollmentOutputCleanupConfiguration) (StoreSet, error) {
	if c.UserAnonymization == nil || c.MFAEnrollment == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_user_anonymization_totp_aborted_enrollment_output"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{totpAbortedEnrollmentOutputCleanup: &selected})
}

// UserAnonymizationTOTPAbortedEnrollmentOutputWorker uses the graph's primary
// database and native enrollment owner, without returning enrollment material.
type UserAnonymizationTOTPAbortedEnrollmentOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationTOTPAbortedEnrollmentOutputs exposes only explicitly enabled
// dispatch. Calls on the returned worker require an initialized graph.
func (f FeatureSet) UserAnonymizationTOTPAbortedEnrollmentOutputs() (*UserAnonymizationTOTPAbortedEnrollmentOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || !graph.userAnonymization.totpAbortedEnrollmentOutputCleanupEnabled() {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationTOTPAbortedEnrollmentOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// TOTPAbortedEnrollmentOutputErasureResult distinguishes a lawful hold from
// known committed or already committed disposal of the exact native output.
type TOTPAbortedEnrollmentOutputErasureResult struct{ Held bool }

// Discover authenticates one bounded page of attached, denied TOTP enrollment
// originals with retained output. Start with an empty after and finish each
// returned original with Erase before advancing NextAfter. A skipped page may
// have More and no originals; a hold returns neither. This transaction ends
// before Erase starts. Exhaustion is not MFA clearance or acknowledgement.
func (w *UserAnonymizationTOTPAbortedEnrollmentOutputWorker) Discover(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (kernel.UserAnonymizeTOTPAbortedEnrollmentOutputCandidates, error) {
	if w == nil {
		return kernel.UserAnonymizeTOTPAbortedEnrollmentOutputCandidates{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		(*userAnonymizationState).totpAbortedEnrollmentOutputCleanupEnabled,
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (kernel.UserAnonymizeTOTPAbortedEnrollmentOutputCandidates, error) {
			selected := state.totpAbortedEnrollmentOutputSelection
			selection := kernel.UserAnonymizeConsumerSelection{
				ID: "identity/mfa", Contract: selected.Contract, RetentionPolicyVersion: selected.RetentionPolicyVersion,
			}
			return state.totpAbortedEnrollmentOutputOwner.ListAbortedEnrollmentOutputCandidates(ctx, tx, scope, selection, after, limit)
		})
}

// Erase disposes of a known original's retained output under the exact pending
// admission. It leaves the original sealed input, claim, receipt and audit
// intact. A hold leaves all material intact. After an uncertain commit, retry
// with the identical scope and original. It does not discover originals, erase
// committed enrollment output, acknowledge MFA or complete the cascade.
func (w *UserAnonymizationTOTPAbortedEnrollmentOutputWorker) Erase(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (TOTPAbortedEnrollmentOutputErasureResult, error) {
	if w == nil {
		return TOTPAbortedEnrollmentOutputErasureResult{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		(*userAnonymizationState).totpAbortedEnrollmentOutputCleanupEnabled,
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (TOTPAbortedEnrollmentOutputErasureResult, error) {
			status, err := state.totpAbortedEnrollmentOutputOwner.StageAbortedEnrollmentOutputErasure(ctx, tx, scope, original, state.totpAbortedEnrollmentOutputSelection)
			if err != nil {
				return TOTPAbortedEnrollmentOutputErasureResult{}, err
			}
			switch status {
			case kernel.UserAnonymizeTOTPAbortedEnrollmentOutputStaged:
				return TOTPAbortedEnrollmentOutputErasureResult{}, nil
			case kernel.UserAnonymizeTOTPAbortedEnrollmentOutputHeld:
				return TOTPAbortedEnrollmentOutputErasureResult{Held: true}, nil
			default:
				return TOTPAbortedEnrollmentOutputErasureResult{}, identity.UnavailableError{}
			}
		})
}

func (s *userAnonymizationState) totpAbortedEnrollmentOutputCleanupEnabled() bool {
	return s != nil && s.totpAbortedEnrollmentOutputCleanup != nil && s.totpAbortedEnrollmentOutputCleanup.Enable && s.totpAbortedEnrollmentOutputOwner != nil
}
