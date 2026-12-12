package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationPasswordReauthenticationRecordWorker dispatches explicitly
// selected native cleanup from a live Reference graph, never from HTTP.
type UserAnonymizationPasswordReauthenticationRecordWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordReauthenticationRecordSweepResult reports scoped
// proof-payload dispositions. It does not acknowledge the password consumer.
type UserAnonymizationPasswordReauthenticationRecordSweepResult struct {
	NextAfter identity.CommandID
	More      bool
	Held      bool
	Disposed  int
}

// Format withholds the original command cursor from diagnostics.
func (UserAnonymizationPasswordReauthenticationRecordSweepResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.UserAnonymizationPasswordReauthenticationRecordSweepResult(redacted)")
}

// UserAnonymizationPasswordReauthenticationRecords returns the explicitly
// selected worker. Preparation or retention alone never enables dispatch.
func (f FeatureSet) UserAnonymizationPasswordReauthenticationRecords() (*UserAnonymizationPasswordReauthenticationRecordWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordReauthenticationRecords == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordReauthenticationRecordWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases up to 16 retained signed originals for the admitted, unheld
// proof subject in one primary transaction. Start with empty after, and use
// NextAfter only on success with More. After ambiguity retry the same cursor;
// original dispositions cannot repeat. A live hold returns no cursor. No
// proof, password or bearer is returned, and no completion is acknowledged.
func (w *UserAnonymizationPasswordReauthenticationRecordWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPasswordReauthenticationRecordSweepResult, error) {
	if w == nil {
		return UserAnonymizationPasswordReauthenticationRecordSweepResult{}, identity.UnavailableError{}
	}
	result, err := w.service.sweepPasswordOrigins(ctx, scope, after, limit, passwordReauthenticationRecordSweep)
	return UserAnonymizationPasswordReauthenticationRecordSweepResult{NextAfter: result.NextAfter, More: result.More, Held: result.Held, Disposed: result.Disposed}, err
}
