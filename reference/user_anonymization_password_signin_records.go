package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationPasswordSigninRecordWorker borrows a selected Reference
// graph. It provides trusted Go dispatch, not a public HTTP route.
type UserAnonymizationPasswordSigninRecordWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordSigninRecordSweepResult describes a bounded page
// of exact signed-payload dispositions. It does not acknowledge the password
// consumer or complete account anonymization.
type UserAnonymizationPasswordSigninRecordSweepResult struct {
	NextAfter identity.CommandID
	More      bool
	Held      bool
	Disposed  int
}

// Format withholds the pseudonymous original-command cursor.
func (UserAnonymizationPasswordSigninRecordSweepResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.UserAnonymizationPasswordSigninRecordSweepResult(redacted)")
}

// UserAnonymizationPasswordSigninRecords returns the explicitly selected
// password retention worker. Keeping the schema alone never selects it.
func (f FeatureSet) UserAnonymizationPasswordSigninRecords() (*UserAnonymizationPasswordSigninRecordWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordSigninRecords == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordSigninRecordWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases up to 16 retained signed payloads for the exact pending,
// unheld cascade. An empty after starts at the beginning. Continue from
// NextAfter when More is true. Holds and errors never return a cursor. After
// an uncertain commit, repeat from the same after; it observes the remaining
// retained rows rather than returning an invented receipt for the ended work.
// Original sign-in command receipts and session effects remain unchanged.
func (w *UserAnonymizationPasswordSigninRecordWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPasswordSigninRecordSweepResult, error) {
	if w == nil {
		return UserAnonymizationPasswordSigninRecordSweepResult{}, identity.UnavailableError{}
	}
	result, err := w.service.sweepPasswordOrigins(ctx, scope, after, limit, passwordSigninRecordSweep)
	return UserAnonymizationPasswordSigninRecordSweepResult{NextAfter: result.NextAfter, More: result.More, Held: result.Held, Disposed: result.Disposed}, err
}
