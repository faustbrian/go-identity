package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationPhoneResetRequestOutputWorker borrows an initialized graph
// for explicitly selected trusted Go dispatch. It mounts no route or job.
type UserAnonymizationPhoneResetRequestOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPhoneResetRequestOutputSweepResult reports one committed
// candidate window. NextAfter is the last inspected original, not the last
// emitted or disposed output. Thus an empty disposal page may advance it.
// Drained describes only that candidate window's snapshot, never completion
// of the password consumer or account. Held/error results expose no progress.
// Disposed and Absent count native writer observations, not acknowledgements;
// an identical retry may skip already disposed originals and count zero.
type UserAnonymizationPhoneResetRequestOutputSweepResult struct {
	NextAfter identity.CommandID
	Drained   bool
	Held      bool
	Disposed  int
	Absent    int
}

// Format withholds original command cursors from diagnostics.
func (UserAnonymizationPhoneResetRequestOutputSweepResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.UserAnonymizationPhoneResetRequestOutputSweepResult(redacted)")
}

// UserAnonymizationPhoneResetRequestOutputs returns the selected worker.
// Retaining history or selecting another reset variant never enables dispatch.
func (f FeatureSet) UserAnonymizationPhoneResetRequestOutputs() (*UserAnonymizationPhoneResetRequestOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.phoneResetRequestOutputs == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPhoneResetRequestOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep inspects at most 16 original grant candidates and erases only eligible
// keyed phone-reset request generated outputs under the exact live pending,
// unheld admission. Start with empty after and continue with NextAfter until
// Drained, including successful pages with zero disposals. Ordering is native
// Capability C-collation text, not decoded binary or issuance time. Keep the
// original scope and cursor for retries after cancellation or uncertain commit;
// errors return no progress. The original input, safe receipt, plan, grant,
// challenge, delivery and completion remain with their current owners. No
// password, browser or proof is accepted, and no lifecycle completion is made.
func (w *UserAnonymizationPhoneResetRequestOutputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPhoneResetRequestOutputSweepResult, error) {
	var zero UserAnonymizationPhoneResetRequestOutputSweepResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	result, err := w.service.sweepPasswordOrigins(ctx, scope, after, limit, phoneResetRequestOutputSweep)
	if err != nil {
		return zero, err
	}
	return UserAnonymizationPhoneResetRequestOutputSweepResult{
		NextAfter: result.NextAfter, Drained: !result.More && !result.Held,
		Held: result.Held, Disposed: result.Disposed, Absent: result.Absent,
	}, nil
}

func (c *UserAnonymizationConfiguration) phoneResetRequestOutputHistorySelected() bool {
	return c != nil && (c.EnablePhonePasswordResetRequestOutputSweep || c.RetainPhonePasswordResetRequestOutputSweepHistory ||
		c.EnablePhoneResetRequestOutputDurableProgress || c.RetainPhoneResetRequestOutputDurableProgressHistory)
}

func validatePhoneResetRequestOutputSelection(c StoreConfiguration) error {
	if n := c.UserAnonymization; n != nil && n.EnablePhoneResetRequestOutputDurableProgress && !n.EnablePhonePasswordResetRequestOutputSweep {
		return identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_request_output_progress"}
	}
	if c.UserAnonymization.phoneResetRequestOutputHistorySelected() && c.PhonePasswordReset == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_request_output"}
	}
	return nil
}
