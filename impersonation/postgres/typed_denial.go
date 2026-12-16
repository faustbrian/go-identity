package impersonationpostgres

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

const denialResultMarkerSQL = `SELECT requester_id,request_digest,denied_at FROM identity_impersonation.denials
 WHERE tenant_id=$1 AND grant_id=$2 AND command_id=$3 AND denier_id=$4 AND target_id=$5 AND policy_id=$6
 AND policy_version=$7::text::numeric AND before_version=$8 AND after_version=$9`

// PrivateDenyResultService exposes original denied Grant history only under a
// separate current private-disclosure policy. It owns no additional writes.
type PrivateDenyResultService struct {
	native     *Service
	disclosure authorization.Service
}

func (PrivateDenyResultService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.PrivateDenyResultService(redacted)"))
}

func (PrivateDenyResultService) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PrivateDenyResultService) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewPrivateDenyResultService opts into native private Grant results. The
// supplied policy must separately allow the named
// identity.impersonation.deny-result-private action for each result. It does
// not replace ordinary denial authorization or install any HTTP route.
func NewPrivateDenyResultService(native *Service, disclosure authorization.Service) (*PrivateDenyResultService, error) {
	if native == nil || !native.denial || nilOwner(disclosure) {
		return nil, impersonation.ErrInvalidInput
	}
	return &PrivateDenyResultService{native: native, disclosure: disclosure}, nil
}

// Execute accepts only a denial prepared by this native service. If denial
// commits but the private result cannot be disclosed, it returns the committed
// receipt, a zero typed result and an error. It never repeats a committed write.
func (s *PrivateDenyResultService) Execute(ctx context.Context, prepared PreparedCommand) (impersonation.DenyResult, identity.CommandResult, error) {
	if s == nil || s.native == nil || ctx == nil || prepared.state == nil || prepared.state.owner != s.native || prepared.state.phase == nil ||
		prepared.state.phase.deny == nil || prepared.state.phase.binding.OperationID != denyAction {
		return impersonation.DenyResult{}, identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.native.config.Coordinator.MaximumDuration)
	defer stop()
	receipt, err := s.native.Execute(bounded, prepared)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return impersonation.DenyResult{}, receipt, err
	}
	return s.project(bounded, prepared.state.phase.actor.input, receipt)
}

// Recover reconciles only the original denial binding. The original freshly
// authenticated denier needs current recovery and named denial permission as
// well as separate private-disclosure permission. No operation is reissued.
func (s *PrivateDenyResultService) Recover(ctx context.Context, auth Authentication, binding identity.CommandBinding) (impersonation.DenyResult, identity.CommandResult, error) {
	if s == nil || s.native == nil || ctx == nil {
		return impersonation.DenyResult{}, identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	if binding.OperationID != denyAction {
		return impersonation.DenyResult{}, identity.CommandResult{}, identity.ForbiddenError{}
	}
	bounded, stop := context.WithTimeout(ctx, s.native.config.Coordinator.MaximumDuration)
	defer stop()
	receipt, err := s.native.Recover(bounded, auth, binding)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return impersonation.DenyResult{}, receipt, err
	}
	return s.project(bounded, auth, receipt)
}

func (s *PrivateDenyResultService) project(ctx context.Context, auth Authentication, receipt identity.CommandResult) (impersonation.DenyResult, identity.CommandResult, error) {
	var zero impersonation.DenyResult
	op, _ := approvalOperation(denyAction)
	b := receipt.Binding
	id := impersonation.GrantID(b.RecordID)
	actor := identity.UserID(b.ActorID)
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Validate() != nil || receipt.Feature == nil || receipt.Feature.Operation != op ||
		receipt.Feature.BeforeVersion < 1 || receipt.Feature.BeforeVersion > 32 || receipt.Feature.AfterVersion != receipt.Feature.BeforeVersion+1 ||
		b.RecordID == string(b.CommandID) || b.CorrelationID != string(b.CommandID) || b.ActorKind != authorization.SubjectUser || actor == b.UserID || !validStoredGrantKey(b.TenantID, id) {
		return zero, identity.CommandResult{}, identity.UnavailableError{}
	}
	before := receipt.Feature.BeforeVersion
	n := s.native
	retained, err := n.readDeniedGrant(ctx, b, before)
	if err != nil {
		return zero, receipt, err
	}
	g := retained.grant
	reviewers := make([]identity.UserID, 0, len(retained.approvals))
	for _, approval := range retained.approvals {
		reviewers = append(reviewers, approval.approver)
	}
	current := n.binding(denyAction, b.CommandID, id, b.TenantID, actor, b.UserID)
	if err := authorizePrivateGrantResult(ctx, s.disclosure, current.PolicyVersion, n.config.Session.Validation.Clock.Now().UTC(), denyAction, b, g.requester, reviewers); err != nil {
		return zero, receipt, err
	}
	// Scope and private request reason share the authenticated original
	// envelope. Check private access before opening it, then separately check
	// the ordinary denial action against its exact original scope.
	original, err := openRequest(ctx, n.config.Envelopes, g.tenant, g.id, g.requester, g.target, g.digest, g.payload)
	if err != nil {
		return zero, receipt, storageReadError(ctx)
	}
	if err := n.authorize(ctx, current, original.request.Scope()); err != nil {
		return zero, receipt, err
	}
	approvals, err := n.openTerminalApprovalInputs(ctx, g, original.request, retained.approvals)
	if err != nil {
		return zero, receipt, err
	}
	grant, err := impersonation.RestoreDeniedGrant(impersonation.DenialHistory{GrantID: g.id, Request: original.request,
		RequestedAt: g.requestedAt, DeniedAt: retained.deniedAt, BeforeVersion: before, Approvals: approvals})
	if err != nil || grant.Version() != receipt.Feature.AfterVersion || !grant.ExpiresAt().Equal(g.expiresAt) {
		return zero, receipt, storageReadError(ctx)
	}
	if err := n.requireActor(ctx, auth, b); err != nil {
		return zero, identity.CommandResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return zero, receipt, err
	}
	return impersonation.DenyResult{Grant: grant}, receipt, nil
}

type retainedDeniedGrant struct {
	grant     grantRecord
	deniedAt  time.Time
	approvals []approvalRecord
}

func (s *Service) readDeniedGrant(ctx context.Context, b identity.CommandBinding, before uint64) (retainedDeniedGrant, error) {
	var zero retainedDeniedGrant
	var requester string
	var digest []byte
	var deniedAt time.Time
	args := append(denialRecoveryArgs(b), versionArgument(before), versionArgument(before+1))
	if err := s.pool.Raw().QueryRow(ctx, denialResultMarkerSQL, args...).Scan(&requester, &digest, &deniedAt); err != nil {
		return zero, storageReadError(ctx)
	}
	g, err := s.readTerminalOriginalGrant(ctx, b, requester, digest, deniedAt)
	if err != nil || requester == string(b.ActorID) || !deniedAt.Before(g.expiresAt) {
		return zero, storageReadError(ctx)
	}
	result := retainedDeniedGrant{grant: g, deniedAt: deniedAt.UTC()}
	// Only configurable storage could deny a pending grant after a prior
	// approval. A v1 predecessor never reads v10 ordinal columns, even when
	// today's service selects a different writer profile.
	if before == 1 {
		return result, nil
	}
	// A pending denial predecessor is at most version 32 (31 prior approvals).
	if before > 32 {
		return zero, storageReadError(ctx)
	}
	result.approvals, err = s.readTerminalApprovalOrdinals(ctx, g, int(before)-1)
	if err != nil {
		return zero, err
	}
	for _, approval := range result.approvals {
		if approval.commandID == b.CommandID {
			return zero, storageReadError(ctx)
		}
	}
	return result, nil
}
