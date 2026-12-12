package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationPhoneResetRequestInputWorker borrows an initialized graph
// for explicitly selected, trusted Go dispatch. It mounts no route or job.
type UserAnonymizationPhoneResetRequestInputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPhoneResetRequestInputSweepResult reports one committed
// candidate window. NextAfter is the last inspected original. Drained applies
// only to this snapshot, not completion of the password consumer or account.
// Disposed includes inputs marked on an earlier run by the same admission.
// Held and errors expose no cursor or progress.
type UserAnonymizationPhoneResetRequestInputSweepResult struct {
	NextAfter identity.CommandID
	Drained   bool
	Held      bool
	Disposed  int
	Absent    int
}

// Format withholds original command cursors from diagnostics.
func (UserAnonymizationPhoneResetRequestInputSweepResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.UserAnonymizationPhoneResetRequestInputSweepResult(redacted)")
}

// UserAnonymizationPhoneResetRequestInputs returns the selected worker.
// Retaining history or selecting an output sweep never enables this worker.
func (f FeatureSet) UserAnonymizationPhoneResetRequestInputs() (*UserAnonymizationPhoneResetRequestInputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.phoneResetRequestInputs == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPhoneResetRequestInputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases retained encrypted input for up to 16 original keyed
// phone-reset requests under the exact pending, unheld subject admission.
// Start with an empty after and continue with NextAfter until Drained. Ordering
// uses the native Capability C-collation text cursor. Retry the original cursor
// after cancellation or uncertain commit. This does not erase output, alter
// recovery receipts or advance the account's lifecycle.
func (w *UserAnonymizationPhoneResetRequestInputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPhoneResetRequestInputSweepResult, error) {
	if w == nil {
		return UserAnonymizationPhoneResetRequestInputSweepResult{}, identity.UnavailableError{}
	}
	result, err := w.service.sweepPasswordOrigins(ctx, scope, after, limit, phoneResetRequestInputSweep)
	if err != nil {
		return UserAnonymizationPhoneResetRequestInputSweepResult{}, err
	}
	return UserAnonymizationPhoneResetRequestInputSweepResult{
		NextAfter: result.NextAfter, Drained: !result.More && !result.Held,
		Held: result.Held, Disposed: result.Disposed, Absent: result.Absent,
	}, nil
}

func (c *UserAnonymizationConfiguration) phoneResetRequestInputHistorySelected() bool {
	return c != nil && (c.EnablePhonePasswordResetRequestInputSweep || c.RetainPhonePasswordResetRequestInputSweepHistory || c.phoneResetHistoricalInputHistorySelected())
}
