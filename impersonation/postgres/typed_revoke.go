package impersonationpostgres

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

// PrivateRevokeResultService exposes the full historical revoked Grant only
// after a separate private-disclosure decision. It owns no additional writes.
type PrivateRevokeResultService struct {
	native     *Service
	disclosure authorization.Service
}

func (PrivateRevokeResultService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.PrivateRevokeResultService(redacted)"))
}

func (PrivateRevokeResultService) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PrivateRevokeResultService) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewPrivateRevokeResultService explicitly opts into native private Grant
// disclosure. The supplied policy must separately authorize the named
// identity.impersonation.revoke-result-private action for each result. This
// constructor performs no I/O and does not install an HTTP endpoint.
func NewPrivateRevokeResultService(native *Service, disclosure authorization.Service) (*PrivateRevokeResultService, error) {
	if native == nil || !native.revocation || nilOwner(disclosure) {
		return nil, impersonation.ErrInvalidInput
	}
	return &PrivateRevokeResultService{native: native, disclosure: disclosure}, nil
}

// Execute accepts only a revoke prepared by this native service. If it
// commits but private disclosure fails, the exact committed receipt is still
// returned with a zero typed result and an error. Use Recover rather than
// creating another revoke command when the outcome is uncertain.
func (s *PrivateRevokeResultService) Execute(ctx context.Context, prepared PreparedCommand) (impersonation.RevokeResult, identity.CommandResult, error) {
	if s == nil || s.native == nil || ctx == nil || prepared.state == nil || prepared.state.owner != s.native || prepared.state.phase == nil ||
		prepared.state.phase.revoke == nil || prepared.state.phase.binding.OperationID != revokeAction {
		return impersonation.RevokeResult{}, identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.native.config.Coordinator.MaximumDuration)
	defer stop()
	receipt, err := s.native.Execute(bounded, prepared)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return impersonation.RevokeResult{}, receipt, err
	}
	return s.project(bounded, prepared.state.phase.actor.input, receipt)
}

// Recover reconciles only an original revoke binding. The original freshly
// authenticated revoker still needs current recovery, named revoke, and
// separate private-disclosure authorization. It never repeats revocation.
func (s *PrivateRevokeResultService) Recover(ctx context.Context, auth Authentication, binding identity.CommandBinding) (impersonation.RevokeResult, identity.CommandResult, error) {
	if s == nil || s.native == nil || ctx == nil {
		return impersonation.RevokeResult{}, identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	if binding.OperationID != revokeAction {
		return impersonation.RevokeResult{}, identity.CommandResult{}, identity.ForbiddenError{}
	}
	bounded, stop := context.WithTimeout(ctx, s.native.config.Coordinator.MaximumDuration)
	defer stop()
	receipt, err := s.native.Recover(bounded, auth, binding)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return impersonation.RevokeResult{}, receipt, err
	}
	return s.project(bounded, auth, receipt)
}

func (s *PrivateRevokeResultService) project(ctx context.Context, auth Authentication, receipt identity.CommandResult) (impersonation.RevokeResult, identity.CommandResult, error) {
	var zero impersonation.RevokeResult
	op, _ := approvalOperation(revokeAction)
	b := receipt.Binding
	id := impersonation.GrantID(b.RecordID)
	actor := identity.UserID(b.ActorID)
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Validate() != nil || receipt.Feature == nil || receipt.Feature.Operation != op ||
		receipt.Feature.BeforeVersion < 1 || receipt.Feature.BeforeVersion > 34 || receipt.Feature.AfterVersion != receipt.Feature.BeforeVersion+1 ||
		b.RecordID == string(b.CommandID) || b.CorrelationID != string(b.CommandID) || b.ActorKind != authorization.SubjectUser || actor == b.UserID || !validStoredGrantKey(b.TenantID, id) {
		return zero, identity.CommandResult{}, identity.UnavailableError{}
	}
	n := s.native
	current := n.binding(revokeAction, b.CommandID, id, b.TenantID, actor, b.UserID)
	if err := n.authorizeRevocation(ctx, current); err != nil {
		return zero, receipt, err
	}
	retained, err := n.readRevokedGrant(ctx, receipt)
	if err != nil {
		return zero, receipt, err
	}
	reviewers := make([]identity.UserID, 0, len(retained.approvals))
	for _, approval := range retained.approvals {
		reviewers = append(reviewers, approval.approver)
	}
	if err := authorizePrivateRevokeResult(ctx, s.disclosure, current.PolicyVersion, n.config.Session.Validation.Clock.Now().UTC(), b, retained.grant.requester, reviewers); err != nil {
		return zero, receipt, err
	}
	grant, err := n.restoreRevokedGrant(ctx, retained, receipt.Feature.BeforeVersion)
	if err != nil || grant.Version() != receipt.Feature.AfterVersion {
		return zero, receipt, storageReadError(ctx)
	}
	if err := n.requireActor(ctx, auth, b); err != nil {
		return zero, identity.CommandResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return zero, receipt, err
	}
	return impersonation.RevokeResult{Grant: grant}, receipt, nil
}
