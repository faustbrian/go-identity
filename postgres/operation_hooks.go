package postgres

import (
	"context"
	"encoding/base64"
	"slices"

	identity "github.com/faustbrian/go-identity"
)

// operationHooks is the coordinator's selection of application hooks.
//
// Selection: NewCoordinator admits only registered feature operations whose
// exact owner implements RequestKeyPreparationContributor, and refuses the
// dedicated entry points (account unlink, user anonymize, admin user
// ban/unban), the canonical selectors (SAML start, SCIM Bulk) and SCIM
// standalone PATCH. For a selected operation the only request-key entry
// point is ResolvePreparedRequestKey; ResolveRequestKey,
// ResolvePreparedCanonicalRequest and SCIM standalone preparation refuse it,
// so every command admitted by a request key ran Before. ExecutePreparedFeature
// refuses a selected operation's command that no request key mapped, before
// any durable effect and without After, so neither phase can be bypassed. A
// command mapped before hooks were enabled still runs, observed by After
// without Before.
//
// Before runs once per new request key in ResolvePreparedRequestKey, after
// request-key authorization and before the first durable write (the
// request-key mapping), outside any SQL transaction. A replay of an existing
// key never runs Before. A rejection returns identity.HookRejectedError and
// writes nothing; a hook failure or timeout returns a redacted
// UnavailableError and writes nothing.
//
// After runs once when ExecutePreparedFeature returns a result for a selected
// operation, after its transaction closed: committed, not committed, or
// unknown (including in-progress and fingerprint conflicts, which say nothing
// about the command's own outcome). A replay of a terminal journal entry is
// observed with Replayed set. After errors are redacted and never change the
// returned result or roll anything back. After shares the caller's deadline:
// once it has passed, the runner skips After and nothing is observed. Hooks see only the operation, tenant,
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

// dedicatedRequestKeyOperations prepare through their own entry points
// (unlink, anonymize, admin status), the canonical protocol selectors (SAML
// start, SCIM Bulk) or SCIM standalone preparation, none of which runs Before.
var dedicatedRequestKeyOperations = []string{
	accountUnlinkRequestKeyOperation, identity.UserAnonymizeOperation, adminStatusBan, adminStatusUnban,
	scimBulkRequestRoute, scimStandalonePatchRoute, SSOSAMLSigninStartOperation().OperationID,
}

// validateHookOperations admits only operations whose path runs both sides:
// a registered feature whose exact owner prepares request keys
// (ResolvePreparedRequestKey) and executes through ExecutePreparedFeature.
func (h *operationHooks) validate(registry *ContributorRegistry) error {
	if h == nil {
		return nil
	}
	for _, op := range h.operations {
		if slices.Contains(dedicatedRequestKeyOperations, op) {
			return coordinatorError()
		}
		i, exists := registry.state.featureOwner[op]
		if !exists {
			return coordinatorError()
		}
		if _, prepares := registry.state.entries[i].contributor.(RequestKeyPreparationContributor); !prepares {
			return coordinatorError()
		}
	}
	return nil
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
	case identity.CommitOutcomeNotCommitted:
		outcome = identity.AttemptedCommitOutcomeNotCommitted
	case identity.CommitOutcomeConflict, identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress, identity.CommitOutcomeInvalid:
		// A fingerprint conflict says nothing about the command's own outcome,
		// and the rest are not terminal: observed as unknown, never rolled back.
	}
	// The result is already final; an observer failure is intentionally dropped.
	_ = h.runner.After(ctx, identity.AfterHookInput{
		Context:     hookOperationContext(ctx, b.OperationID, b.TenantID, b.ActorID, b.CommandID),
		Observation: identity.HookObservation{Outcome: outcome, Notes: []identity.PolicyReason{}, Replayed: replayed},
	})
}

// requireHookedRequestKey refuses a selected operation's command that no
// request key of this coordinator's namespace mapped for its tenant, actor
// and route.
func (c *Coordinator) requireHookedRequestKey(ctx context.Context, b identity.CommandBinding) error {
	if !c.hooks.selects(b.OperationID) {
		return nil
	}
	if c.requestKeys == nil {
		return invalidPreparation()
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(id) != 16 {
		return invalidPreparation()
	}
	var mapped bool
	if err := c.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.request_key_mappings WHERE namespace=$1 AND tenant_id=$2 AND actor_id=$3 AND route_id=$4 AND command_id=$5)`,
		c.requestKeys.Namespace, string(b.TenantID), string(b.ActorID), b.OperationID, id).Scan(&mapped); err != nil {
		return readFailure(ctx, err)
	}
	if !mapped {
		return invalidPreparation()
	}
	return nil
}
