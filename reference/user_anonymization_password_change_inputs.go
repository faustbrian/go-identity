package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationPasswordChangeInputWorker borrows an initialized Reference
// graph for explicitly selected input disposal. It starts no jobs.
type UserAnonymizationPasswordChangeInputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordChangeInputSweepResult reports one committed page.
// Disposed includes inputs already marked by the same admitted cascade, and
// Absent includes origins without eligible keyed input. Neither acknowledges
// the password consumer or completes the account.
type UserAnonymizationPasswordChangeInputSweepResult struct {
	NextAfter identity.CommandID
	More      bool
	Held      bool
	Disposed  int
	Absent    int
}

// Format keeps pseudonymous cursors out of diagnostics.
func (UserAnonymizationPasswordChangeInputSweepResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.UserAnonymizationPasswordChangeInputSweepResult(redacted)")
}

// UserAnonymizationPasswordChangeInputs returns the selected trusted Go worker.
// Input history retention and output dispatch do not enable this worker.
func (f FeatureSet) UserAnonymizationPasswordChangeInputs() (*UserAnonymizationPasswordChangeInputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordChangeInputs == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordChangeInputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases original request input for up to 16 committed keyed changes in
// the exact pending cascade. Begin with empty after; continue with NextAfter
// while More. Holds and errors do not advance the page; retry the original
// cursor after an uncertain commit. This preserves output, credentials and
// authorized original-command recovery. The initiating key cannot execute
// again for an erased input.
func (w *UserAnonymizationPasswordChangeInputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPasswordChangeInputSweepResult, error) {
	if w == nil {
		return UserAnonymizationPasswordChangeInputSweepResult{}, identity.UnavailableError{}
	}
	result, err := w.service.sweepPasswordChangeOrigins(ctx, scope, after, limit, passwordChangeInputSweep)
	return UserAnonymizationPasswordChangeInputSweepResult(result), err
}
