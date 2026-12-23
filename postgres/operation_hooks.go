package postgres

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
)

// operationHooks is the coordinator's selection of application hooks.
//
// OperationHooks: for each selected operation on the prepared-request path,
// Before runs once per new request key, after request-key authorization and
// before the first durable write (the request-key mapping), outside any SQL
// transaction. A replay of an existing key never runs Before. A rejection
// returns identity.HookRejectedError and writes nothing; a hook failure or
// timeout returns a redacted UnavailableError and writes nothing.
//
// After runs once when ExecutePreparedFeature returns a result for a selected
// operation, after its transaction closed: committed, not committed (including
// conflicts) or unknown (including in-progress). An exact keyed replay is
// observed with Replayed set. After errors are redacted and never change the
// returned result or roll anything back. Hooks see only the operation, tenant,
// actor, command ID (OperationContext.CommandID, the dedupe key) and the
// caller's deadline; no fields are passed and enrichment is refused in this
// profile. Observers act on the first terminal outcome per command ID: an
// attempt can end Unknown and a later replay report the resolved outcome.
type operationHooks struct {
	runner     *identity.HookRunner
	operations []string
}

func newOperationHooks(runner *identity.HookRunner, operations []string) (*operationHooks, error) {
	if runner == nil && len(operations) == 0 {
		return nil, nil
	}
	if runner == nil || len(operations) == 0 || len(operations) > 64 {
		return nil, coordinatorError()
	}
	for i, op := range operations {
		if !queryScopeText(op) || slices.Contains(operations[:i], op) {
			return nil, coordinatorError()
		}
	}
	return &operationHooks{runner: runner, operations: slices.Clone(operations)}, nil
}

func (h *operationHooks) selects(operation string) bool {
	return h != nil && slices.Contains(h.operations, operation)
}

func hookOperationContext(ctx context.Context, operation string, tenant identity.TenantID, actor identity.ActorID, command identity.CommandID) identity.OperationContext {
	out := identity.OperationContext{OperationID: operation, TenantID: tenant, ActorID: actor, CommandID: command, CorrelationID: string(command)}
	if deadline, ok := ctx.Deadline(); ok {
		out.Deadline = deadline
	}
	return out
}

func (h *operationHooks) before(ctx context.Context, scope RequestKeyScope, command identity.CommandID) error {
	if !h.selects(scope.RouteID) {
		return nil
	}
	result, err := h.runner.Before(ctx, identity.BeforeHookInput{Context: hookOperationContext(ctx, scope.RouteID, scope.TenantID, scope.ActorID, command)})
	if err != nil {
		if ctx.Err() != nil {
			return readFailure(ctx, ctx.Err())
		}
		return identity.UnavailableError{}
	}
	switch result.Decision {
	case identity.BeforeHookContinue:
		if len(result.Enrichments) != 0 {
			return identity.UnavailableError{}
		}
		return nil
	case identity.BeforeHookReject:
		return identity.HookRejectedError{Reasons: slices.Clone(result.Reasons)} // Never echoed to clients.
	default:
		return identity.UnavailableError{}
	}
}

func (h *operationHooks) after(ctx context.Context, b identity.CommandBinding, result identity.CommandResult, replayed bool) {
	if !h.selects(b.OperationID) || b.CommandID == "" {
		return
	}
	outcome := identity.AttemptedCommitOutcomeUnknown
	switch result.Outcome {
	case identity.CommitOutcomeCommitted:
		outcome = identity.AttemptedCommitOutcomeCommitted
	case identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict:
		outcome = identity.AttemptedCommitOutcomeNotCommitted
	case identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress, identity.CommitOutcomeInvalid:
		// Not terminal: observed as unknown, never as rolled back.
	}
	// The result is already final; an observer failure is intentionally dropped.
	_ = h.runner.After(ctx, identity.AfterHookInput{
		Context:     hookOperationContext(ctx, b.OperationID, b.TenantID, b.ActorID, b.CommandID),
		Observation: identity.HookObservation{Outcome: outcome, Notes: []identity.PolicyReason{}, Replayed: replayed},
	})
}
