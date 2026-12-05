package postgres

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSessionUpdateWork borrows the exact admitted session consumer's
// transaction and subject. It grants only terminal update-binding inspection to
// the trusted native snapshot-disposal owner, not public receipt disclosure,
// command execution, recovery, acknowledgement or permission to delete. Use it
// serially within the originating finite context and transaction; neither may
// be replaced or retained beyond that borrow. Zero is non-actionable.
type UserAnonymizeSessionUpdateWork struct {
	state *userAnonymizeSessionUpdateState
}

type userAnonymizeSessionUpdateState struct {
	ctx   context.Context
	tx    pgx.Tx
	scope UserAnonymizeCascadeScope
	held  bool
}

// Format keeps the admitted subject, transaction and original context private.
func (UserAnonymizeSessionUpdateWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeSessionUpdateWork(redacted)"))
}

// MarshalJSON rejects serialization of borrowed native custody.
func (UserAnonymizeSessionUpdateWork) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LockUserAnonymizeSessionUpdates borrows the caller's existing finite native
// transaction after the shared admission locks prove the exact pending subject,
// original committed trigger, frozen identity/session contract and live hold.
// It opens no transaction, invokes no policy or contributor, and reads no
// native session table. The caller retains commit/rollback ownership.
func LockUserAnonymizeSessionUpdates(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (UserAnonymizeSessionUpdateWork, error) {
	if ctx == nil || selection.ID != "identity/session" {
		return UserAnonymizeSessionUpdateWork{}, identity.InvalidInputError{Field: "user_anonymize_session_updates"}
	}
	if _, finite := ctx.Deadline(); !finite {
		return UserAnonymizeSessionUpdateWork{}, identity.InvalidInputError{Field: "user_anonymize_session_updates"}
	}
	if err := ctx.Err(); err != nil {
		return UserAnonymizeSessionUpdateWork{}, readFailure(ctx, err)
	}
	admission, err := LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return UserAnonymizeSessionUpdateWork{}, err
	}
	return UserAnonymizeSessionUpdateWork{state: &userAnonymizeSessionUpdateState{
		ctx: ctx, tx: tx, scope: scope, held: admission.Held,
	}}, nil
}

// Held reports the admission's live locked hold. Zero fails closed as held and
// never reads history. This projection does not extend the borrowing lifetime.
func (w UserAnonymizeSessionUpdateWork) Held() bool {
	return w.state == nil || w.state.held
}

// CommittedUpdate returns only the original full terminal binding for this
// admitted subject's exact self-session update and version successor. It shares
// recovery's canonical scope, frozen-plan and terminal-receipt validation but
// cannot reconcile pending work, claim a command or disclose a native payload.
// Clean pending history returns ConflictError; every denial returns zero custody
// and a typed redacted error. The earlier origin/call cancellation or deadline
// bounds each read, and a closed borrowing transaction cannot be substituted.
func (w UserAnonymizeSessionUpdateWork) CommittedUpdate(ctx context.Context, command identity.CommandID, sessionID string, before, after uint64) (binding identity.CommandBinding, err error) {
	if w.Held() || w.state.ctx == nil || nilQueryDependency(w.state.tx) {
		return binding, identity.ForbiddenError{}
	}
	if ctx == nil || !queryScopeText(sessionID) || before == 0 || before == ^uint64(0) || after != before+1 {
		return binding, identity.InvalidInputError{Field: "user_anonymize_session_update"}
	}
	if _, parseErr := identity.ParseCommandID(string(command)); parseErr != nil {
		return binding, identity.InvalidInputError{Field: "user_anonymize_session_update"}
	}
	if ctx.Err() != nil {
		return binding, readFailure(ctx, ctx.Err())
	}
	if w.state.ctx.Err() != nil {
		return binding, readFailure(w.state.ctx, w.state.ctx.Err())
	}
	bounded, cancel := context.WithCancel(w.state.ctx)
	if deadline, ok := ctx.Deadline(); ok {
		cancel()
		bounded, cancel = context.WithDeadline(w.state.ctx, deadline)
	}
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	defer func() {
		if ctx.Err() != nil {
			err = readFailure(ctx, ctx.Err())
		} else if w.state.ctx.Err() != nil {
			err = readFailure(w.state.ctx, w.state.ctx.Err())
		} else if bounded.Err() != nil {
			err = readFailure(bounded, bounded.Err())
		}
		if err != nil {
			binding = identity.CommandBinding{}
		}
	}()
	if bounded.Err() != nil {
		return binding, readFailure(bounded, bounded.Err())
	}
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(command))
	observed, readErr := readRecoveryObservation(bounded, w.state.tx, id)
	defer func() {
		clear(observed.scope)
		clear(observed.result)
		clear(observed.plan)
		clear(observed.fingerprint)
		clear(observed.declaration)
	}()
	operation := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.update",
		SchemaID: "session-update", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	query := identity.RecoveryQuery{CommandID: command, TenantID: w.state.scope.TenantID, UserID: w.state.scope.UserID,
		ActorID: identity.ActorID(w.state.scope.UserID), ActorKind: authorization.SubjectUser,
		OperationID: operation.OperationID, RecordID: sessionID}
	result, receiptErr := commandReceipt(query, observed, readErr)
	if receiptErr != nil {
		return binding, receiptErr
	}
	if result.Feature == nil || result.Feature.Operation != operation {
		return binding, identity.ForbiddenError{}
	}
	plan, _, planErr := observedCommandPlan(result.Binding, &operation, observed)
	native := ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}
	if planErr != nil || plan.Feature == nil || plan.Feature.Contributor != native || plan.Feature.Operation != operation ||
		plan.SubjectType != "session" || plan.Lifecycle == nil || plan.Lifecycle.EventType != "session.updated.v1" ||
		plan.Lifecycle.BeforeVersion != before || plan.Lifecycle.AfterVersion != after {
		return binding, identity.UnavailableError{}
	}
	if result.Outcome == identity.CommitOutcomeInProgress {
		return binding, identity.ConflictError{}
	}
	if result.Outcome != identity.CommitOutcomeCommitted || result.Feature.BeforeVersion != before || result.Feature.AfterVersion != after {
		return binding, identity.ForbiddenError{}
	}
	return result.Binding, nil
}
