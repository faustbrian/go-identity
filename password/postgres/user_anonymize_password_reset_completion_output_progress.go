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

// UserAnonymizePasswordResetCompletionOutputProgressResult describes a
// provisional EMAIL reset-completion generated-output page. Disposed includes
// same-generation markers; Absent includes originals without generated output.
// Exhausted concerns only this family, never the Password consumer or account.
type UserAnonymizePasswordResetCompletionOutputProgressResult struct {
	After     identity.CommandID
	Exhausted bool
	Held      bool
	Disposed  int
	Absent    int
}

// Format keeps pseudonymous original command identifiers out of diagnostics.
func (UserAnonymizePasswordResetCompletionOutputProgressResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "passwordpostgres.UserAnonymizePasswordResetCompletionOutputProgressResult(redacted)")
}

// StageUserAnonymizePasswordResetCompletionOutputProgress borrows a finite
// primary transaction for up to 16 EMAIL reset-completion originals. It uses
// the locked stored predecessor, never a caller-selected successor. The caller
// supplies expectedAfter only for exact retry ownership; a stale predecessor
// conflicts before origin inspection or disposition, including after an
// uncertain commit. Read fresh durable progress before choosing later work.
//
// The native replacement inventory chooses candidates independently of output
// presence. The existing kernel writer stages or confirms each generated
// output before progress advances in this same transaction. Phone completion,
// reset request, prepared input, original receipt, verifier, consumer
// acknowledgement and account closure are untouched. Hold exposes no progress
// and stages nothing. Every error returns zero and requires rollback; success
// is provisional until caller commit. Retain all admission locks until then.
func (r *Repository) StageUserAnonymizePasswordResetCompletionOutputProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, expectedAfter identity.CommandID, limit int) (UserAnonymizePasswordResetCompletionOutputProgressResult, error) {
	var zero UserAnonymizePasswordResetCompletionOutputProgressResult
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
	work, err := kernel.LockUserAnonymizePasswordResetCompletionOutputProgress(call, tx, scope, kernel.UserAnonymizePasswordResetCompletionOutputSelection(selection))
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
		return UserAnonymizePasswordResetCompletionOutputProgressResult{Held: true}, nil
	}
	if current.After != expectedAfter {
		return zero, identity.ConflictError{}
	}
	if current.Exhausted {
		return UserAnonymizePasswordResetCompletionOutputProgressResult{After: current.After, Exhausted: true}, nil
	}
	page, err := r.ListUserAnonymizePasswordResetCompletionOrigins(call, tx, scope, selection, UserAnonymizePasswordResetCompletionOriginPage{After: current.After, Limit: limit})
	if err != nil {
		return zero, err
	}
	if page.Held {
		return UserAnonymizePasswordResetCompletionOutputProgressResult{Held: true}, nil
	}
	// This tail remains closed: kernel prepareCredentialReset takes the same
	// root user lock and requires active authority before native applyResetMaterial
	// can insert a replacement. Pending anonymization suspends that user under
	// this admission lock, so no later email completion can create a new origin.
	result := UserAnonymizePasswordResetCompletionOutputProgressResult{After: current.After, Exhausted: !page.HasMore}
	for _, command := range page.Commands {
		outcome, err := kernel.StageUserAnonymizePasswordResetCompletionOutputErasure(call, tx, scope, command, kernel.UserAnonymizePasswordResetCompletionOutputSelection(selection))
		if err != nil {
			return zero, err
		}
		switch outcome.Status {
		case kernel.UserAnonymizePasswordResetCompletionOutputStaged:
			result.Disposed++
		case kernel.UserAnonymizePasswordResetCompletionOutputAbsent:
			result.Absent++
		default:
			// Owner/hold locks remain retained. Do not commit any earlier
			// output disposition if a later candidate becomes unknown or held.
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
