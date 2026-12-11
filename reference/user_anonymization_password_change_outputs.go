package reference

import (
	"context"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationPasswordChangeOutputWorker borrows an initialized Reference
// graph for explicitly selected, trusted dispatch. It starts no jobs.
type UserAnonymizationPasswordChangeOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordChangeOutputSweepResult reports one committed page.
// Disposed includes originals already marked by the same cascade generation;
// Absent includes candidates without generated output. Neither count is a
// consumer acknowledgement or grounds to finalize an account.
type UserAnonymizationPasswordChangeOutputSweepResult struct {
	NextAfter identity.CommandID
	More      bool
	Held      bool
	Disposed  int
	Absent    int
}

// Format keeps pseudonymous cursors out of diagnostics.
func (UserAnonymizationPasswordChangeOutputSweepResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.UserAnonymizationPasswordChangeOutputSweepResult(redacted)")
}

// UserAnonymizationPasswordChangeOutputs returns the selected direct-Go worker.
// Retaining migration history alone does not select dispatch.
func (f FeatureSet) UserAnonymizationPasswordChangeOutputs() (*UserAnonymizationPasswordChangeOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordChangeOutputs == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordChangeOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases generated output for up to 16 original password-change commands
// in the current pending, unheld cascade. An empty after starts the first page;
// continue with NextAfter when More. Hold and errors never advance the page.
// On an uncertain commit, retry the same scope and original after. The initial
// prepared input, original receipt, replacement record and current credential
// are not changed.
func (w *UserAnonymizationPasswordChangeOutputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPasswordChangeOutputSweepResult, error) {
	var zero UserAnonymizationPasswordChangeOutputSweepResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	if limit < 1 || limit > 16 {
		return zero, identity.InvalidInputError{Field: "password_change_output_sweep_limit"}
	}
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return zero, identity.InvalidInputError{Field: "password_change_output_sweep_cursor"}
		}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if s.passwordChangeOutputs == nil {
		return zero, identity.UnavailableError{}
	}
	call, cancel := context.WithTimeout(call, 5*time.Second)
	defer cancel()
	tx, err := w.service.state.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, checkFailure(call, err)
	}
	defer func() {
		cleanup, finish := context.WithTimeout(context.WithoutCancel(call), time.Second)
		defer finish()
		_ = tx.Rollback(cleanup)
	}()

	selected := s.passwordChangeOutputSelection
	page, err := s.passwordChangeOutputs.ListUserAnonymizePasswordChangeOrigins(call, tx, scope, selected,
		passwordpg.UserAnonymizePasswordChangeOriginPage{After: after, Limit: limit})
	if err != nil {
		return zero, err
	}
	if page.Held {
		return UserAnonymizationPasswordChangeOutputSweepResult{Held: true}, nil
	}
	if len(page.Commands) == 0 {
		return zero, call.Err()
	}
	result := UserAnonymizationPasswordChangeOutputSweepResult{NextAfter: page.NextCursor, More: page.HasMore}
	for _, command := range page.Commands {
		outcome, err := kernel.StageUserAnonymizePasswordChangeOutputErasure(call, tx, scope, command,
			kernel.UserAnonymizePasswordChangeOutputSelection(selected))
		if err != nil {
			return zero, err
		}
		switch outcome.Status {
		case kernel.UserAnonymizePasswordChangeOutputStaged:
			result.Disposed++
		case kernel.UserAnonymizePasswordChangeOutputAbsent:
			result.Absent++
		case kernel.UserAnonymizePasswordChangeOutputHeld:
			return UserAnonymizationPasswordChangeOutputSweepResult{Held: true}, nil
		default:
			return zero, identity.UnavailableError{}
		}
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if err := tx.Commit(call); err != nil {
		// A failed acknowledgement may still have committed. Return no cursor;
		// the native marker makes the exact original page retry safe.
		return zero, identity.UnavailableError{}
	}
	return result, nil
}
