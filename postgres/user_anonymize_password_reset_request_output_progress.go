package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordResetRequestOutputProgress describes scheduling for
// email reset-request generated output only, not completion or phone output.
// Exhausted is not a Password consumer acknowledgement, proof of other material
// cleanup, or account terminalization.
// After is the last canonically enumerated original, ordered by native C-collation text.
// UpdatedAt is PostgreSQL UTC, or zero before the first committed page. Held
// hides all progress; a held value has no cursor, exhaustion flag or timestamp.
type UserAnonymizePasswordResetRequestOutputProgress struct {
	After     identity.CommandID
	Exhausted bool
	Held      bool
	UpdatedAt time.Time
}

// Format keeps pseudonymous cursors and progress timing out of diagnostics.
func (UserAnonymizePasswordResetRequestOutputProgress) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePasswordResetRequestOutputProgress(redacted)"))
}

// UserAnonymizePasswordResetRequestOutputProgressWork borrows one admitted primary
// transaction. LockUserAnonymizePasswordResetRequestOutputProgress constructs it.
// The native Password owner must enumerate the canonical next origin page from
// Current().After, stage each selected output in this same transaction, then
// call Advance once. This trusted persistence seam does not verify enumeration
// or output cleanup and must not accept a caller-selected successor. It cannot
// commit, start jobs or acknowledge a consumer. Use serially; never retain it
// after its context or transaction ends. Storage errors require caller rollback;
// malformed or stale predecessors are rejected before the CAS.
type UserAnonymizePasswordResetRequestOutputProgressWork struct {
	state *passwordResetRequestOutputProgressWork
}

type passwordResetRequestOutputProgressWork struct {
	ctx       context.Context
	tx        pgx.Tx
	scope     UserAnonymizeCascadeScope
	selection UserAnonymizePasswordResetRequestOutputSelection
	current   UserAnonymizePasswordResetRequestOutputProgress
	after     string
	advanced  bool
}

// Format keeps transaction and admission state out of diagnostics.
func (UserAnonymizePasswordResetRequestOutputProgressWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePasswordResetRequestOutputProgressWork(redacted)"))
}

// LockUserAnonymizePasswordResetRequestOutputProgress rechecks the exact committed
// pending admission, live user/hold, frozen Password contract and retention
// revision before locking progress on the existing enrolled consumer row.
// A hold returns opaque held Work without inspecting its cursor. The caller
// owns the finite context and existing transaction, retaining all locks until
// commit/rollback. Install both progress migrations before selecting this seam.
func LockUserAnonymizePasswordResetRequestOutputProgress(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizePasswordResetRequestOutputSelection) (UserAnonymizePasswordResetRequestOutputProgressWork, error) {
	var zero UserAnonymizePasswordResetRequestOutputProgressWork
	if ctx != nil && ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if ctx == nil || nilQueryDependency(tx) {
		return zero, invalidPasswordResetRequestOutputProgress()
	}
	if _, finite := ctx.Deadline(); !finite {
		return zero, invalidPasswordResetRequestOutputProgress()
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	state := &passwordResetRequestOutputProgressWork{ctx: ctx, tx: tx, scope: scope, selection: selection}
	if admission.Held {
		state.current.Held = true
		return UserAnonymizePasswordResetRequestOutputProgressWork{state: state}, nil
	}
	var after string
	var exhausted bool
	var updated *time.Time
	err = tx.QueryRow(call, lockUserAnonymizePasswordResetRequestOutputProgressSQL, string(scope.TenantID), string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10), selection.Contract.Version, selection.Contract.Fingerprint[:]).Scan(&after, &exhausted, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	_, cursorErr := passwordResetRequestOutputProgressCursor(identity.CommandID(after))
	validCursor := cursorErr == nil
	initial := updated == nil && len(after) == 0 && !exhausted
	progressed := updated != nil && postgresExactTime(*updated) && (after != "" || exhausted)
	if !validCursor || !initial && !progressed {
		return zero, identity.UnavailableError{}
	}
	state.after = after
	state.current.Exhausted = exhausted
	state.current.After = identity.CommandID(after)
	if updated != nil {
		state.current.UpdatedAt = updated.UTC()
	}
	return UserAnonymizePasswordResetRequestOutputProgressWork{state: state}, nil
}

// Current returns a copy of transaction-bound scheduling state, never authority
// to skip enumeration or conclude consumer cleanup. A zero or expired Work
// returns no state. Its values are provisional until the caller commits.
func (w UserAnonymizePasswordResetRequestOutputProgressWork) Current() (UserAnonymizePasswordResetRequestOutputProgress, error) {
	if w.state == nil || w.state.ctx == nil {
		return UserAnonymizePasswordResetRequestOutputProgress{}, invalidPasswordResetRequestOutputProgress()
	}
	if err := w.state.ctx.Err(); err != nil {
		return UserAnonymizePasswordResetRequestOutputProgress{}, err
	}
	return w.state.current, nil
}

// Advance stages one native-owned page against the exact locked text
// predecessor. The native Password owner, not an external caller, supplies the
// successor after canonical enumeration and successful output staging. Only an
// explicitly exhausted page may retain the predecessor, including the empty
// initial page. Exhaustion is irreversible. A stale expected predecessor, held
// or exhausted Work, or a second call cannot mutate progress. No cursor or
// completion is inferred from an arbitrary maximum command identifier.
//
// Commit progress and all page dispositions together. If commit is unknown,
// discard this Work and lock fresh progress in a new transaction; do not assume
// either this provisional return or an older caller cursor is durable.
func (w UserAnonymizePasswordResetRequestOutputProgressWork) Advance(ctx context.Context, expectedAfter, nextAfter identity.CommandID, exhausted bool) (UserAnonymizePasswordResetRequestOutputProgress, error) {
	var zero UserAnonymizePasswordResetRequestOutputProgress
	if ctx != nil && ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if ctx == nil || w.state == nil || w.state.ctx == nil {
		return zero, invalidPasswordResetRequestOutputProgress()
	}
	if _, finite := ctx.Deadline(); !finite {
		return zero, invalidPasswordResetRequestOutputProgress()
	}
	if err := w.state.ctx.Err(); err != nil {
		return zero, err
	}
	// Capability's retained origin index orders canonical IDs as C-collation
	// text. Decoded byte order would skip or reject valid native request pages.
	expected, expectedErr := passwordResetRequestOutputProgressCursor(expectedAfter)
	next, nextErr := passwordResetRequestOutputProgressCursor(nextAfter)
	if expectedErr != nil || nextErr != nil {
		return zero, invalidPasswordResetRequestOutputProgress()
	}
	s := w.state
	if s.advanced || s.current.Held || s.current.Exhausted || expected != s.after {
		return zero, identity.ConflictError{}
	}
	if next < expected || next == expected && !exhausted {
		return zero, identity.ConflictError{}
	}
	deadline, _ := s.ctx.Deadline()
	call, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stopCancellation := context.AfterFunc(s.ctx, cancel)
	defer stopCancellation()
	call, budget := context.WithTimeout(call, 5*time.Second)
	defer budget()
	var updated time.Time
	err := s.tx.QueryRow(call, advanceUserAnonymizePasswordResetRequestOutputProgressSQL,
		string(s.scope.TenantID), string(s.scope.CascadeID), strconv.FormatUint(s.scope.Generation, 10), expected, next, exhausted,
		s.selection.Contract.Version, s.selection.Contract.Fingerprint[:]).Scan(&updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if !postgresExactTime(updated) {
		return zero, identity.UnavailableError{}
	}
	s.current = UserAnonymizePasswordResetRequestOutputProgress{After: nextAfter, Exhausted: exhausted, UpdatedAt: updated.UTC()}
	s.after, s.advanced = next, true
	return s.current, nil
}

func passwordResetRequestOutputProgressCursor(id identity.CommandID) (string, error) {
	if id != "" {
		if _, err := identity.ParseCommandID(string(id)); err != nil {
			return "", invalidPasswordResetRequestOutputProgress()
		}
	}
	return string(id), nil
}

func invalidPasswordResetRequestOutputProgress() error {
	return identity.InvalidInputError{Field: "user_anonymize_password_reset_request_output_progress"}
}

// Admission already owns the primary user and cascade locks. Point-lock the
// same enrolled row, retaining its exact contract instead of adding a journal.
const lockUserAnonymizePasswordResetRequestOutputProgressSQL = `SELECT password_reset_request_output_after,password_reset_request_output_exhausted,password_reset_request_output_updated_at
 FROM identity.user_anonymize_consumers
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND consumer_id='identity/password'
 AND contract_version=$4 AND contract_fingerprint=$5 FOR UPDATE`

const advanceUserAnonymizePasswordResetRequestOutputProgressSQL = `UPDATE identity.user_anonymize_consumers
 SET password_reset_request_output_after=$5::text COLLATE "C",password_reset_request_output_exhausted=$6,
 password_reset_request_output_updated_at=GREATEST(password_reset_request_output_updated_at,pg_catalog.clock_timestamp())
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND consumer_id='identity/password'
 AND password_reset_request_output_after=$4::text COLLATE "C" AND NOT password_reset_request_output_exhausted
 AND contract_version=$7 AND contract_fingerprint=$8
 RETURNING password_reset_request_output_updated_at`
