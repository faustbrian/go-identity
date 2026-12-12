package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePhoneResetCompletionOutputProgress describes scheduling for
// phone reset-completion generated output only, not request or email output.
// Exhausted is not a Password consumer acknowledgement, proof of other material
// cleanup, or account terminalization.
// After is the last canonically enumerated original, ordered by decoded bytes.
// UpdatedAt is PostgreSQL UTC, or zero before the first committed page. Held
// hides all progress; a held value has no cursor, exhaustion flag or timestamp.
type UserAnonymizePhoneResetCompletionOutputProgress struct {
	After     identity.CommandID
	Exhausted bool
	Held      bool
	UpdatedAt time.Time
}

// Format keeps pseudonymous cursors and progress timing out of diagnostics.
func (UserAnonymizePhoneResetCompletionOutputProgress) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePhoneResetCompletionOutputProgress(redacted)"))
}

// UserAnonymizePhoneResetCompletionOutputProgressWork borrows one admitted primary
// transaction. LockUserAnonymizePhoneResetCompletionOutputProgress constructs it.
// The native Password owner must enumerate the canonical next origin page from
// Current().After, stage each selected output in this same transaction, then
// call Advance once. This trusted persistence seam does not verify enumeration
// or output cleanup and must not accept a caller-selected successor. It cannot
// commit, start jobs or acknowledge a consumer. Use serially; never retain it
// after its context or transaction ends. Storage errors require caller rollback;
// malformed or stale predecessors are rejected before the CAS.
type UserAnonymizePhoneResetCompletionOutputProgressWork struct {
	state *phoneResetCompletionOutputProgressWork
}

type phoneResetCompletionOutputProgressWork struct {
	ctx       context.Context
	tx        pgx.Tx
	scope     UserAnonymizeCascadeScope
	selection UserAnonymizePasswordResetCompletionOutputSelection
	current   UserAnonymizePhoneResetCompletionOutputProgress
	after     []byte
	advanced  bool
}

// Format keeps transaction and admission state out of diagnostics.
func (UserAnonymizePhoneResetCompletionOutputProgressWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePhoneResetCompletionOutputProgressWork(redacted)"))
}

// LockUserAnonymizePhoneResetCompletionOutputProgress rechecks the exact committed
// pending admission, live user/hold, frozen Password contract and retention
// revision before locking progress on the existing enrolled consumer row.
// A hold returns opaque held Work without inspecting its cursor. The caller
// owns the finite context and existing transaction, retaining all locks until
// commit/rollback. Install both progress migrations before selecting this seam.
func LockUserAnonymizePhoneResetCompletionOutputProgress(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizePasswordResetCompletionOutputSelection) (UserAnonymizePhoneResetCompletionOutputProgressWork, error) {
	var zero UserAnonymizePhoneResetCompletionOutputProgressWork
	if ctx != nil && ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if ctx == nil || nilQueryDependency(tx) {
		return zero, invalidPhoneResetCompletionOutputProgress()
	}
	if _, finite := ctx.Deadline(); !finite {
		return zero, invalidPhoneResetCompletionOutputProgress()
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	state := &phoneResetCompletionOutputProgressWork{ctx: ctx, tx: tx, scope: scope, selection: selection}
	if admission.Held {
		state.current.Held = true
		return UserAnonymizePhoneResetCompletionOutputProgressWork{state: state}, nil
	}
	var after []byte
	var exhausted bool
	var updated *time.Time
	err = tx.QueryRow(call, lockUserAnonymizePhoneResetCompletionOutputProgressSQL, string(scope.TenantID), string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10), selection.Contract.Version, selection.Contract.Fingerprint[:]).Scan(&after, &exhausted, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	validCursor := len(after) == 0 || len(after) == 16
	initial := updated == nil && len(after) == 0 && !exhausted
	progressed := updated != nil && postgresExactTime(*updated) && (len(after) == 16 || exhausted)
	if !validCursor || !initial && !progressed {
		return zero, identity.UnavailableError{}
	}
	state.after = bytes.Clone(after)
	state.current.Exhausted = exhausted
	if len(after) != 0 {
		id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(after))
		if err != nil {
			return zero, identity.UnavailableError{}
		}
		state.current.After = id
	}
	if updated != nil {
		state.current.UpdatedAt = updated.UTC()
	}
	return UserAnonymizePhoneResetCompletionOutputProgressWork{state: state}, nil
}

// Current returns a copy of transaction-bound scheduling state, never authority
// to skip enumeration or conclude consumer cleanup. A zero or expired Work
// returns no state. Its values are provisional until the caller commits.
func (w UserAnonymizePhoneResetCompletionOutputProgressWork) Current() (UserAnonymizePhoneResetCompletionOutputProgress, error) {
	if w.state == nil || w.state.ctx == nil {
		return UserAnonymizePhoneResetCompletionOutputProgress{}, invalidPhoneResetCompletionOutputProgress()
	}
	if err := w.state.ctx.Err(); err != nil {
		return UserAnonymizePhoneResetCompletionOutputProgress{}, err
	}
	return w.state.current, nil
}

// Advance stages one native-owned page against the exact locked binary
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
func (w UserAnonymizePhoneResetCompletionOutputProgressWork) Advance(ctx context.Context, expectedAfter, nextAfter identity.CommandID, exhausted bool) (UserAnonymizePhoneResetCompletionOutputProgress, error) {
	var zero UserAnonymizePhoneResetCompletionOutputProgress
	if ctx != nil && ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if ctx == nil || w.state == nil || w.state.ctx == nil {
		return zero, invalidPhoneResetCompletionOutputProgress()
	}
	if _, finite := ctx.Deadline(); !finite {
		return zero, invalidPhoneResetCompletionOutputProgress()
	}
	if err := w.state.ctx.Err(); err != nil {
		return zero, err
	}
	// These families share native 16-byte command ordering, not progress state
	// or exhaustion. Reuse only the existing canonical binary cursor decoder.
	expected, expectedErr := passwordChangeOutputProgressCursor(expectedAfter)
	next, nextErr := passwordChangeOutputProgressCursor(nextAfter)
	if expectedErr != nil || nextErr != nil {
		return zero, invalidPhoneResetCompletionOutputProgress()
	}
	s := w.state
	if s.advanced || s.current.Held || s.current.Exhausted || !bytes.Equal(expected, s.after) {
		return zero, identity.ConflictError{}
	}
	order := bytes.Compare(next, expected)
	if order < 0 || order == 0 && !exhausted {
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
	err := s.tx.QueryRow(call, advanceUserAnonymizePhoneResetCompletionOutputProgressSQL,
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
	s.current = UserAnonymizePhoneResetCompletionOutputProgress{After: nextAfter, Exhausted: exhausted, UpdatedAt: updated.UTC()}
	s.after, s.advanced = bytes.Clone(next), true
	return s.current, nil
}

func invalidPhoneResetCompletionOutputProgress() error {
	return identity.InvalidInputError{Field: "user_anonymize_phone_reset_completion_output_progress"}
}

// Admission already owns the primary user and cascade locks. Point-lock the
// same enrolled row, retaining its exact contract instead of adding a journal.
const lockUserAnonymizePhoneResetCompletionOutputProgressSQL = `SELECT phone_reset_completion_output_after,phone_reset_completion_output_exhausted,phone_reset_completion_output_updated_at
 FROM identity.user_anonymize_consumers
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND consumer_id='identity/password'
 AND contract_version=$4 AND contract_fingerprint=$5 FOR UPDATE`

const advanceUserAnonymizePhoneResetCompletionOutputProgressSQL = `UPDATE identity.user_anonymize_consumers
 SET phone_reset_completion_output_after=$5::bytea,phone_reset_completion_output_exhausted=$6,
 phone_reset_completion_output_updated_at=GREATEST(phone_reset_completion_output_updated_at,pg_catalog.clock_timestamp())
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND consumer_id='identity/password'
 AND phone_reset_completion_output_after=$4::bytea AND NOT phone_reset_completion_output_exhausted
 AND contract_version=$7 AND contract_fingerprint=$8
 RETURNING phone_reset_completion_output_updated_at`
