package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationPasswordResetCompletionOutputWorker borrows an initialized
// graph for trusted Go dispatch. It does not start jobs or mount a route.
type UserAnonymizationPasswordResetCompletionOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordResetCompletionOutputSweepResult reports one
// committed page. Disposed includes originals already marked by the same
// cascade; Absent includes originals without preparation. Neither count
// acknowledges the password consumer or finalizes the account.
type UserAnonymizationPasswordResetCompletionOutputSweepResult struct {
	NextAfter identity.CommandID
	More      bool
	Held      bool
	Disposed  int
	Absent    int
}

// Format keeps pseudonymous cursors out of diagnostics.
func (UserAnonymizationPasswordResetCompletionOutputSweepResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.UserAnonymizationPasswordResetCompletionOutputSweepResult(redacted)")
}

// UserAnonymizationPasswordResetCompletionOutputs returns the selected trusted
// worker. Retaining history or enabling another password worker is insufficient.
func (f FeatureSet) UserAnonymizationPasswordResetCompletionOutputs() (*UserAnonymizationPasswordResetCompletionOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordResetOutputs == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordResetCompletionOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases generated output for at most 16 committed email reset
// completions in the exact pending cascade. Begin with empty after; continue
// with NextAfter while More. Holds and errors do not advance progress; retry
// the same scope and original cursor after an uncertain commit. Exact output
// disposal prevents preparation-dependent retry but preserves authorized
// proof-free receipt recovery and leaves replacement and session effects intact.
func (w *UserAnonymizationPasswordResetCompletionOutputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPasswordResetCompletionOutputSweepResult, error) {
	if w == nil {
		return UserAnonymizationPasswordResetCompletionOutputSweepResult{}, identity.UnavailableError{}
	}
	result, err := w.service.sweepPasswordOrigins(ctx, scope, after, limit, passwordResetOutputSweep)
	return UserAnonymizationPasswordResetCompletionOutputSweepResult(result), err
}
