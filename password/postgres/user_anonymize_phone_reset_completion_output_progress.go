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

// UserAnonymizePhoneResetCompletionOutputProgressResult describes a
// provisional phone reset-completion generated-output page. Disposed includes
// same-generation markers; Absent includes originals without generated output.
// Exhausted concerns only this family, never the Password consumer or account.
type UserAnonymizePhoneResetCompletionOutputProgressResult struct {
	After     identity.CommandID
	Exhausted bool
	Held      bool
	Disposed  int
	Absent    int
}

// Format keeps pseudonymous original command identifiers out of diagnostics.
func (UserAnonymizePhoneResetCompletionOutputProgressResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "passwordpostgres.UserAnonymizePhoneResetCompletionOutputProgressResult(redacted)")
}

// StageUserAnonymizePhoneResetCompletionOutputProgress borrows a finite
// primary transaction for up to 16 phone reset-completion originals. It uses
// the locked stored predecessor, never a caller-selected successor. The caller
// supplies expectedAfter only for exact retry ownership; a stale predecessor
// conflicts before origin inspection or disposition, including after an
// uncertain commit. Read fresh durable progress before choosing later work.
//
// The native replacement inventory chooses candidates independently of output
// presence. The existing kernel writer stages or confirms each generated
// output before progress advances in this same transaction. Email completion,
// reset request, prepared input, original receipt, verifier, consumer
// acknowledgement and account closure are untouched. Hold exposes no progress
// and stages nothing. Every error returns zero and requires rollback; success
// is provisional until caller commit. Retain all admission locks until then.
func (r *Repository) StageUserAnonymizePhoneResetCompletionOutputProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, expectedAfter identity.CommandID, limit int) (UserAnonymizePhoneResetCompletionOutputProgressResult, error) {
	var zero UserAnonymizePhoneResetCompletionOutputProgressResult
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
	work, err := kernel.LockUserAnonymizePhoneResetCompletionOutputProgress(call, tx, scope, kernel.UserAnonymizePasswordResetCompletionOutputSelection(selection))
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
		return UserAnonymizePhoneResetCompletionOutputProgressResult{Held: true}, nil
	}
	if current.After != expectedAfter {
		return zero, identity.ConflictError{}
	}
	if current.Exhausted {
		return UserAnonymizePhoneResetCompletionOutputProgressResult{After: current.After, Exhausted: true}, nil
	}
	page, err := r.ListUserAnonymizePhoneResetCompletionOrigins(call, tx, scope, selection, UserAnonymizePhoneResetCompletionOriginPage{After: current.After, Limit: limit})
	if err != nil {
		return zero, err
	}
	if page.Held {
		return UserAnonymizePhoneResetCompletionOutputProgressResult{Held: true}, nil
	}
	// Phone completion uses kernel prepareCredentialReset and the same locked
	// active credential-replacement authority before native applyResetMaterial.
	// Pending anonymization suspends the user under this admission lock, so a
	// later phone completion cannot append another origin beyond this tail.
	result := UserAnonymizePhoneResetCompletionOutputProgressResult{After: current.After, Exhausted: !page.HasMore}
	for _, command := range page.Commands {
		outcome, err := kernel.StageUserAnonymizePhoneResetCompletionOutputErasure(call, tx, scope, command, kernel.UserAnonymizePasswordResetCompletionOutputSelection(selection))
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
