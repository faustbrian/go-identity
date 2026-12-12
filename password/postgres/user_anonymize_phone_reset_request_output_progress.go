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

// UserAnonymizePhoneResetRequestOutputProgressResult describes one provisional
// PHONE reset-request generated-output candidate window. Disposed counts native
// eraser dispositions; Absent counts inspected originals without retained output,
// including previously disposed ones. Neither count includes the lookahead.
// Exhausted concerns only this family, never the Password consumer or account.
type UserAnonymizePhoneResetRequestOutputProgressResult struct {
	After     identity.CommandID
	Exhausted bool
	Held      bool
	Disposed  int
	Absent    int
}

// Format keeps pseudonymous original command identifiers out of diagnostics.
func (UserAnonymizePhoneResetRequestOutputProgressResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "passwordpostgres.UserAnonymizePhoneResetRequestOutputProgressResult(redacted)")
}

// StageUserAnonymizePhoneResetRequestOutputProgress borrows a finite primary
// transaction for up to 32 PHONE reset-request originals in native C-collation
// text order. It reads the locked durable predecessor, not a caller-selected
// successor. expectedAfter checks exact retry ownership; a stale predecessor
// conflicts before origin inspection or disposition, including after an
// uncertain commit. Read fresh durable progress before choosing later work.
//
// The authoritative native origin window advances over absent/disposed output
// as well as retained output. The existing kernel eraser authenticates every
// retained original before progress advances in this same transaction. Email,
// reset completion, delivery, prepared input, original receipt, verifier,
// consumer acknowledgement and account closure are untouched. Hold exposes no
// progress and stages nothing. Every error returns zero and requires rollback;
// success is provisional until caller commit. Retain all admission locks until
// then. Install the selected progress history and native phone origin index.
func (r *Repository) StageUserAnonymizePhoneResetRequestOutputProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, expectedAfter identity.CommandID, limit int) (UserAnonymizePhoneResetRequestOutputProgressResult, error) {
	var zero UserAnonymizePhoneResetRequestOutputProgressResult
	if ctx == nil || !r.configuredWriter() || limit < 1 || limit > 32 {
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
	work, err := kernel.LockUserAnonymizePhoneResetRequestOutputProgress(call, tx, scope, kernel.UserAnonymizePhoneResetRequestOutputSelection(selection))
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
		return UserAnonymizePhoneResetRequestOutputProgressResult{Held: true}, nil
	}
	if current.After != expectedAfter {
		return zero, identity.ConflictError{}
	}
	if current.Exhausted {
		return UserAnonymizePhoneResetRequestOutputProgressResult{After: current.After, Exhausted: true}, nil
	}
	page, inspected, err := r.listCountedUserAnonymizePhoneResetRequestOrigins(call, tx, scope, selection, UserAnonymizePhoneResetRequestOriginPage{After: current.After, Limit: limit})
	if err != nil {
		return zero, err
	}
	if page.Held {
		return UserAnonymizePhoneResetRequestOutputProgressResult{Held: true}, nil
	}
	// phoneResetRequestPhase.AdmitFeaturePreparation and OTP's
	// applyPreparedIssuance require active user authority under the same root
	// row lock used by pending anonymization. Suspension closes issuance before
	// this admitted worker can record exhaustion, including prepared retries.
	result := UserAnonymizePhoneResetRequestOutputProgressResult{After: current.After, Exhausted: page.Drained, Absent: inspected - len(page.Commands)}
	for _, command := range page.Commands {
		outcome, err := kernel.StageUserAnonymizePhoneResetRequestOutputErasure(call, tx, scope, command, kernel.UserAnonymizePhoneResetRequestOutputSelection(selection))
		if err != nil {
			return zero, err
		}
		switch outcome.Status {
		case kernel.UserAnonymizePhoneResetRequestOutputStaged:
			result.Disposed++
		case kernel.UserAnonymizePhoneResetRequestOutputAbsent:
			result.Absent++
		default:
			// Roll back any earlier disposition instead of advancing past an
			// original whose current custody is unknown or held.
			return zero, identity.ConflictError{}
		}
	}
	if page.NextCursor != "" {
		result.After = page.NextCursor
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if _, err := work.Advance(call, current.After, result.After, result.Exhausted); err != nil {
		return zero, err
	}
	return result, nil
}
