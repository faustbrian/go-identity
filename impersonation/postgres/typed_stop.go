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

const stopResultMarkerSQL = `SELECT activation_command_id,stopped_at FROM identity_impersonation.stops
 WHERE tenant_id=$1 AND grant_id=$2 AND command_id=$3 AND actor_id=$4 AND target_id=$5 AND policy_id=$6 AND policy_version=$7::text::numeric`

// PrivateStopResultService adds opt-in original stopped Grant history to the
// native child Stop. It cannot issue, rotate or replace the ordinary parent.
type PrivateStopResultService struct {
	native     *Service
	disclosure authorization.Service
}

func (PrivateStopResultService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.PrivateStopResultService(redacted)"))
}

func (PrivateStopResultService) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PrivateStopResultService) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewPrivateStopResultService opts into native historical results governed by
// the separate identity.impersonation.stop-result-private policy action. It
// performs no I/O and changes neither child authentication nor parent custody.
func NewPrivateStopResultService(native *Service, disclosure authorization.Service) (*PrivateStopResultService, error) {
	if native == nil || !native.selfStop || nilOwner(disclosure) {
		return nil, impersonation.ErrInvalidInput
	}
	return &PrivateStopResultService{native: native, disclosure: disclosure}, nil
}

// Execute commits the existing child Stop first. Private disclosure failure
// returns no Grant but preserves the committed receipt and any exact checked
// original parent observation. Callers must inspect the native receipt even
// when private disclosure returns an error.
func (s *PrivateStopResultService) Execute(ctx context.Context, prepared PreparedStop, originalActor Authentication) (impersonation.StopResult, StopResult, error) {
	var zero impersonation.StopResult
	p := prepared.command.state
	if s == nil || s.native == nil || ctx == nil || p == nil || p.owner != s.native || p.phase == nil || p.phase.stop == nil || p.phase.binding.OperationID != stopAction {
		return zero, StopResult{}, impersonation.ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.native.config.Coordinator.MaximumDuration)
	defer stop()
	native, err := s.native.ExecuteStop(bounded, prepared, originalActor.Bearer)
	if err != nil || native.Receipt.Outcome != identity.CommitOutcomeCommitted {
		return zero, native, err
	}
	result, err := s.project(bounded, originalActor, native.Receipt)
	return result, native, err
}

// Recover reconciles the exact original Stop through child proof, then reads
// protected history only with the original ordinary actor's current named
// Stop and private-result permissions. It does not resume any parent.
func (s *PrivateStopResultService) Recover(ctx context.Context, child StopAuthentication, originalActor Authentication, binding identity.CommandBinding) (impersonation.StopResult, identity.CommandResult, error) {
	var zero impersonation.StopResult
	if s == nil || s.native == nil || ctx == nil {
		return zero, identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	if binding.OperationID != stopAction {
		return zero, identity.CommandResult{}, identity.ForbiddenError{}
	}
	bounded, stop := context.WithTimeout(ctx, s.native.config.Coordinator.MaximumDuration)
	defer stop()
	receipt, err := s.native.RecoverStop(bounded, child, binding)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return zero, receipt, err
	}
	result, err := s.project(bounded, originalActor, receipt)
	return result, receipt, err
}

func (s *PrivateStopResultService) project(ctx context.Context, originalActor Authentication, receipt identity.CommandResult) (impersonation.StopResult, error) {
	var zero impersonation.StopResult
	op, _ := approvalOperation(stopAction)
	b := receipt.Binding
	id := impersonation.GrantID(b.RecordID)
	actor := identity.UserID(b.ActorID)
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Validate() != nil || receipt.Feature == nil || receipt.Feature.Operation != op ||
		b.RecordID == string(b.CommandID) || b.CorrelationID != string(b.CommandID) || b.ActorKind != authorization.SubjectUser || actor == b.UserID || !validStoredGrantKey(b.TenantID, id) {
		return zero, identity.UnavailableError{}
	}
	before, after := receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion
	if before != 1 && (before < 3 || before > 34) || after != before+1 {
		return zero, identity.UnavailableError{}
	}
	n := s.native
	if err := n.requireActor(ctx, originalActor, b); err != nil {
		return zero, err
	}
	current := n.binding(stopAction, b.CommandID, id, b.TenantID, actor, b.UserID)
	if err := n.authorizeStop(ctx, current); err != nil {
		return zero, err
	}
	var activationCommand string
	var stoppedAt time.Time
	if err := n.pool.Raw().QueryRow(ctx, stopResultMarkerSQL, stopRecoveryArgs(b)...).Scan(&activationCommand, &stoppedAt); err != nil || !storageExactTime(stoppedAt.UTC()) {
		return zero, storageReadError(ctx)
	}
	active, err := n.readResultActivation(ctx, b.TenantID, id)
	if err != nil || active == nil || string(active.command) != activationCommand || active.command == b.CommandID ||
		active.status != impersonation.StatusStopped || active.version != after {
		return zero, storageReadError(ctx)
	}
	retained, err := n.readActivationHistory(ctx, b, active, before)
	if err != nil {
		return zero, err
	}
	g := retained.grant
	reviewers := make([]identity.UserID, 0, len(retained.approvals))
	for _, approval := range retained.approvals {
		reviewers = append(reviewers, approval.approver)
	}
	if err := authorizePrivateGrantResult(ctx, s.disclosure, current.PolicyVersion, n.config.Session.Validation.Clock.Now().UTC(), stopAction, b, g.requester, reviewers); err != nil {
		return zero, err
	}
	original, err := openRequest(ctx, n.config.Envelopes, g.tenant, g.id, g.requester, g.target, g.digest, g.payload)
	if err != nil {
		return zero, storageReadError(ctx)
	}
	history, err := n.openActivationHistory(ctx, retained, original.request)
	if err != nil {
		return zero, err
	}
	result, err := impersonation.RestoreStoppedGrant(history, stoppedAt.UTC())
	if err != nil || result.Grant.Version() != after || !result.Grant.ExpiresAt().Equal(g.expiresAt) {
		return zero, storageReadError(ctx)
	}
	if err := n.requireActor(ctx, originalActor, b); err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return result, nil
}
