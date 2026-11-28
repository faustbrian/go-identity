package impersonationpostgres

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

// authorizePrivateRevokeResult requires separate current disclosure authority;
// permission to mutate or recover the original command does not disclose its
// private request and approval reasons. Participants come from retained intent.
func authorizePrivateRevokeResult(ctx context.Context, authorizer authorization.Service, revision uint64, now time.Time, binding identity.CommandBinding, requester identity.UserID, reviewers []identity.UserID) error {
	return authorizePrivateGrantResult(ctx, authorizer, revision, now, revokeAction, binding, requester, reviewers)
}

func authorizePrivateGrantResult(ctx context.Context, authorizer authorization.Service, revision uint64, now time.Time, operation string, binding identity.CommandBinding, requester identity.UserID, reviewers []identity.UserID) error {
	if ctx == nil {
		return identity.ForbiddenError{}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var action authorization.Action
	switch operation {
	case revokeAction:
		action = "identity.impersonation.revoke-result-private"
	case denyAction:
		action = "identity.impersonation.deny-result-private"
	case startAction:
		action = "identity.impersonation.start-result-private"
	case stopAction:
		action = "identity.impersonation.stop-result-private"
	default:
		return identity.ForbiddenError{}
	}
	op, _ := approvalOperation(operation)
	_, grantErr := identity.ParseCommandID(binding.RecordID)
	if nilOwner(authorizer) || revision == 0 || now.IsZero() || now.Location() != time.UTC ||
		binding.ValidateFor(op) != nil || grantErr != nil || binding.RecordID == string(binding.CommandID) ||
		binding.CorrelationID != string(binding.CommandID) || binding.ActorKind != authorization.SubjectUser ||
		identity.UserID(binding.ActorID) == binding.UserID || requester == binding.UserID || len(reviewers) > 32 ||
		operation == denyAction && requester == identity.UserID(binding.ActorID) ||
		(operation == startAction || operation == stopAction) && requester != identity.UserID(binding.ActorID) {
		return identity.ForbiddenError{}
	}
	if _, err := impersonation.NewActor(binding.TenantID, requester); err != nil {
		return identity.ForbiddenError{}
	}
	orderedReviewers := make([]string, len(reviewers))
	seen := make(map[identity.UserID]struct{}, len(reviewers))
	for i, reviewer := range reviewers {
		_, duplicate := seen[reviewer]
		if _, err := impersonation.NewActor(binding.TenantID, reviewer); err != nil || duplicate || reviewer == requester || reviewer == binding.UserID {
			return identity.ForbiddenError{}
		}
		seen[reviewer] = struct{}{}
		// Retained approval receipts use one-based ordinals. Padding preserves
		// decision order when the authorization StringSet canonicalizes values.
		orderedReviewers[i] = fmt.Sprintf("%02d:%s", i+1, reviewer)
	}
	scopes := []string{"request.reason"}
	attributes := authorization.Attributes{
		"impersonation.grant-id":     authorization.StringValue(binding.RecordID),
		"identity.command.id":        authorization.StringValue(string(binding.CommandID)),
		"impersonation.requester-id": authorization.StringValue(string(requester)),
	}
	if len(reviewers) > 0 {
		scopes = append(scopes, "approval.reason")
		attributes["impersonation.reviewers"] = authorization.StringSetValue(orderedReviewers)
	}
	attributes[scopeAttribute] = authorization.StringSetValue(scopes)
	caller := authorization.DecisionContext{
		PolicyRevision: authorization.Revision(revision), CorrelationID: binding.CorrelationID,
		Request: authorization.Request{
			Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(binding.ActorID)},
			Action:  action, Tenant: authorization.TenantID(binding.TenantID),
			Resource:   authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(binding.UserID)},
			Attributes: attributes, Environment: authorization.Environment{Time: now},
		},
	}
	if caller.Validate() != nil {
		return identity.ForbiddenError{}
	}
	decision, err := authorizer.Decide(ctx, caller)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || decision.Revision != caller.PolicyRevision {
		return identity.ForbiddenError{}
	}
	return nil
}
