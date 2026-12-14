package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// TOTPUnattachedEnrollmentOutputCleanupConfiguration selects cleanup of a
// known original native enrollment whose output was retained before attachment.
type TOTPUnattachedEnrollmentOutputCleanupConfiguration struct {
	// Enable exposes trusted Go dispatch. False retains and verifies the history.
	Enable bool
	// UseInstalledHistory verifies caller-managed native history rather than
	// adding Reference-managed steps. Keep the history choice after installation.
	UseInstalledHistory bool
}

// UserAnonymizationTOTPUnattachedEnrollmentOutputWorker uses the graph's exact
// native enrollment owner and primary database. It returns no MFA material.
type UserAnonymizationTOTPUnattachedEnrollmentOutputWorker struct {
	service UserAnonymizationService
	owner   *mfapg.TOTPEnrollmentService
}

// UserAnonymizationTOTPUnattachedEnrollmentOutputs exposes only explicitly
// enabled dispatch. Calls on the returned worker require an initialized graph.
func (f FeatureSet) UserAnonymizationTOTPUnattachedEnrollmentOutputs() (*UserAnonymizationTOTPUnattachedEnrollmentOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || !graph.userAnonymization.totpUnattachedEnrollmentOutputCleanupEnabled() ||
		graph.mfaEnrollment == nil || graph.mfaEnrollment.enable == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationTOTPUnattachedEnrollmentOutputWorker{
		service: UserAnonymizationService{state: f.state}, owner: graph.mfaEnrollment.enable,
	}, nil
}

// Discover authenticates one bounded page of retained preattachment output
// under the selected native owner. Start with an empty after and a limit
// of 1–16. Holds return neither originals nor a cursor. When More is true,
// NextAfter advances past examined mappings, even on a page with no matches.
// Retain that cursor only after every returned original has been recovered
// and erased in separate transactions. Retry the current page if any original
// remains InProgress or its disposition is uncertain. Discovery does not
// settle enrollments, grant erasure authority or acknowledge MFA cleanup.
func (w *UserAnonymizationTOTPUnattachedEnrollmentOutputWorker) Discover(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputCandidates, error) {
	if w == nil || w.owner == nil {
		return kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputCandidates{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		(*userAnonymizationState).totpUnattachedEnrollmentOutputCleanupEnabled,
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputCandidates, error) {
			return w.owner.ListUnattachedEnrollmentOutputCandidates(ctx, tx, scope, state.totpUnattachedOutputSelection, after, limit)
		})
}

// Recover settles only the exact known original after its lease expires. A
// live lease remains in progress; a current hold returns no receipt. Recovery
// does not erase output. Call Erase separately once NotCommitted is known.
func (w *UserAnonymizationTOTPUnattachedEnrollmentOutputWorker) Recover(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (kernel.UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult, error) {
	if w == nil || w.owner == nil {
		return kernel.UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		(*userAnonymizationState).totpUnattachedEnrollmentOutputCleanupEnabled,
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (kernel.UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult, error) {
			return w.owner.RecoverUnattachedEnrollment(ctx, tx, scope, original, state.totpUnattachedOutputSelection)
		})
}

// TOTPUnattachedEnrollmentOutputErasureResult distinguishes a lawful hold
// from committed or already committed disposal of the exact native output.
type TOTPUnattachedEnrollmentOutputErasureResult struct{ Held bool }

// Erase disposes of only the exact settled original's generated output. It
// keeps original input, provenance, receipt and audit. After an uncertain
// commit, retry with the same scope and original. This does not discover
// originals, erase attached output, or acknowledge MFA or the cascade.
func (w *UserAnonymizationTOTPUnattachedEnrollmentOutputWorker) Erase(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (TOTPUnattachedEnrollmentOutputErasureResult, error) {
	if w == nil || w.owner == nil {
		return TOTPUnattachedEnrollmentOutputErasureResult{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		(*userAnonymizationState).totpUnattachedEnrollmentOutputCleanupEnabled,
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (TOTPUnattachedEnrollmentOutputErasureResult, error) {
			frozen := state.totpUnattachedOutputSelection
			status, err := w.owner.StageUnattachedEnrollmentOutputErasure(ctx, tx, scope, original, kernel.UserAnonymizeTOTPEnrollmentOutputSelection{
				Contract: frozen.Contract, RetentionPolicyVersion: frozen.RetentionPolicyVersion,
			})
			if err != nil {
				return TOTPUnattachedEnrollmentOutputErasureResult{}, err
			}
			switch status {
			case kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputStaged:
				return TOTPUnattachedEnrollmentOutputErasureResult{}, nil
			case kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputHeld:
				return TOTPUnattachedEnrollmentOutputErasureResult{Held: true}, nil
			default:
				return TOTPUnattachedEnrollmentOutputErasureResult{}, identity.UnavailableError{}
			}
		})
}

func (s *userAnonymizationState) totpUnattachedEnrollmentOutputCleanupEnabled() bool {
	return s != nil && s.totpUnattachedOutputCleanup != nil && s.totpUnattachedOutputCleanup.Enable
}
