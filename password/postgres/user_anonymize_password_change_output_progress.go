package passwordpostgres

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordChangeOutputProgressResult describes one provisional
// generated-output page. Disposed includes same-generation committed markers;
// Absent includes originals that never generated output. Exhausted schedules
// only this family and is not an acknowledgement of the Password consumer.
type UserAnonymizePasswordChangeOutputProgressResult struct {
	After     identity.CommandID
	Exhausted bool
	Held      bool
	Disposed  int
	Absent    int
}

// Format keeps pseudonymous original command identifiers out of diagnostics.
func (UserAnonymizePasswordChangeOutputProgressResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "passwordpostgres.UserAnonymizePasswordChangeOutputProgressResult(redacted)")
}

// StageUserAnonymizePasswordChangeOutputProgress borrows a finite primary
// transaction and stages up to 16 canonical native originals from its locked
// stored cursor. expectedAfter is only the caller's exact retry predecessor;
// callers cannot choose a successor or exhaustion. A different predecessor
// conflicts before inspection or erasure, so an uncertain commit cannot make
// an exact retry silently consume a later page.
//
// The native replacement inventory selects candidates, never output presence.
// The kernel independently stages or confirms each generated-output result,
// then advances this family's progress in the same transaction. Input, original
// receipts, current credentials, consumer acknowledgement and account closure
// remain untouched. Hold exposes no stored progress and stages nothing. Every
// error returns zero and requires rollback; success remains provisional until
// the caller commits. Retain all admission locks through commit or rollback.
func (r *Repository) StageUserAnonymizePasswordChangeOutputProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, expectedAfter identity.CommandID, limit int) (UserAnonymizePasswordChangeOutputProgressResult, error) {
	var zero UserAnonymizePasswordChangeOutputProgressResult
	if ctx == nil || !r.configuredWriter() || limit < 1 || limit > 16 {
		return zero, password.ErrPasswordWork
	}
	if _, finite := ctx.Deadline(); !finite {
		return zero, password.ErrPasswordWork
	}
	if expectedAfter != "" {
		if _, err := identity.ParseCommandID(string(expectedAfter)); err != nil {
			return zero, password.ErrPasswordWork
		}
	}
	call, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return zero, err
	}
	work, err := kernel.LockUserAnonymizePasswordChangeOutputProgress(call, tx, scope, kernel.UserAnonymizePasswordChangeOutputSelection(selection))
	if err != nil {
		return zero, err
	}
	current, err := work.Current()
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if current.Held {
		return UserAnonymizePasswordChangeOutputProgressResult{Held: true}, nil
	}
	if current.After != expectedAfter {
		return zero, identity.ConflictError{}
	}
	if current.Exhausted {
		return UserAnonymizePasswordChangeOutputProgressResult{After: current.After, Exhausted: true}, nil
	}
	page, err := r.ListUserAnonymizePasswordChangeOrigins(call, tx, scope, selection, UserAnonymizePasswordChangeOriginPage{After: current.After, Limit: limit})
	if err != nil {
		return zero, err
	}
	if page.Held {
		return UserAnonymizePasswordChangeOutputProgressResult{Held: true}, nil
	}
	result := UserAnonymizePasswordChangeOutputProgressResult{After: current.After, Exhausted: !page.HasMore}
	for _, command := range page.Commands {
		outcome, err := kernel.StageUserAnonymizePasswordChangeOutputErasure(call, tx, scope, command, kernel.UserAnonymizePasswordChangeOutputSelection(selection))
		if err != nil {
			return zero, err
		}
		switch outcome.Status {
		case kernel.UserAnonymizePasswordChangeOutputStaged:
			result.Disposed++
		case kernel.UserAnonymizePasswordChangeOutputAbsent:
			result.Absent++
		default:
			// The same transaction retains the owner's hold lock. A later
			// held/unknown result cannot safely commit earlier dispositions.
			return zero, identity.ConflictError{}
		}
		result.After = command
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if _, err := work.Advance(call, current.After, result.After, result.Exhausted); err != nil {
		return zero, err
	}
	return result, nil
}
