package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationPasswordResetRequestOutputWorker borrows an initialized
// graph for explicit trusted Go dispatch. It mounts no route or job.
type UserAnonymizationPasswordResetRequestOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordResetRequestOutputSweepResult reports one committed
// page. Disposed includes same-generation repeats; Absent includes candidates
// without output. Neither acknowledges the consumer or finalizes an account.
type UserAnonymizationPasswordResetRequestOutputSweepResult UserAnonymizationPasswordChangeOutputSweepResult

// Format withholds original command cursors from diagnostics.
func (UserAnonymizationPasswordResetRequestOutputSweepResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.UserAnonymizationPasswordResetRequestOutputSweepResult(redacted)")
}

// UserAnonymizationPasswordResetRequestOutputs returns the selected trusted
// worker. Queued email erasure and retained migration history are insufficient.
func (f FeatureSet) UserAnonymizationPasswordResetRequestOutputs() (*UserAnonymizationPasswordResetRequestOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.resetRequestOutputs == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordResetRequestOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases generated output for up to 16 original committed email reset
// requests in the current pending, unheld cascade. Start with empty after;
// continue with NextAfter while More. Hold and errors do not advance progress.
// After an uncertain commit, retry the same scope and original cursor. The
// original plan, result, issuance, delivery and scoped replay remain with
// their current owners. An empty page is not a consumer acknowledgement.
func (w *UserAnonymizationPasswordResetRequestOutputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPasswordResetRequestOutputSweepResult, error) {
	if w == nil {
		return UserAnonymizationPasswordResetRequestOutputSweepResult{}, identity.UnavailableError{}
	}
	result, err := w.service.sweepPasswordOrigins(ctx, scope, after, limit, passwordResetRequestOutputSweep)
	return UserAnonymizationPasswordResetRequestOutputSweepResult(result), err
}

func (s *userAnonymizationState) resetOriginHistorySelected() bool {
	return s.resetDeliveryEnabled || s.resetRequestOutputHistory
}
