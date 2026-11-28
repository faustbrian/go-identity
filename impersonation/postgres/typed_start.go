package impersonationpostgres

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

// PrivateStartResultService reads the original activated Grant and child
// metadata. It is separate from Start's one-time credential delivery.
type PrivateStartResultService struct {
	native     *Service
	disclosure authorization.Service
}

func (PrivateStartResultService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.PrivateStartResultService(redacted)"))
}

func (PrivateStartResultService) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PrivateStartResultService) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewPrivateStartResultService opts into native historical results with the
// separate identity.impersonation.start-result-private policy action. It
// performs no I/O and does not consume or reveal credentials.
func NewPrivateStartResultService(native *Service, disclosure authorization.Service) (*PrivateStartResultService, error) {
	if native == nil || native.activation == nil || nilOwner(disclosure) {
		return nil, impersonation.ErrInvalidInput
	}
	return &PrivateStartResultService{native: native, disclosure: disclosure}, nil
}

// Recover returns the original active snapshot even after later transitions.
// It needs the original ordinary requester, current named Start/recovery
// permissions and separate private-result permission. On a private result
// failure the exact committed receipt still describes the original mutation.
// The Session is metadata, never a bearer or a stop synchronizer.
func (s *PrivateStartResultService) Recover(ctx context.Context, auth Authentication, binding identity.CommandBinding) (impersonation.StartResult, identity.CommandResult, error) {
	var zero impersonation.StartResult
	if s == nil || s.native == nil || ctx == nil {
		return zero, identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	if binding.OperationID != startAction {
		return zero, identity.CommandResult{}, identity.ForbiddenError{}
	}
	bounded, stop := context.WithTimeout(ctx, s.native.config.Coordinator.MaximumDuration)
	defer stop()
	receipt, err := s.native.Recover(bounded, auth, binding)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return zero, receipt, err
	}
	return s.project(bounded, auth, receipt)
}

func (s *PrivateStartResultService) project(ctx context.Context, auth Authentication, receipt identity.CommandResult) (impersonation.StartResult, identity.CommandResult, error) {
	var zero impersonation.StartResult
	op, _ := approvalOperation(startAction)
	b := receipt.Binding
	id := impersonation.GrantID(b.RecordID)
	actor := identity.UserID(b.ActorID)
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Validate() != nil || receipt.Feature == nil || receipt.Feature.Operation != op ||
		receipt.Feature.BeforeVersion == 1 || receipt.Feature.BeforeVersion > 33 || receipt.Feature.AfterVersion != receipt.Feature.BeforeVersion+1 ||
		b.RecordID == string(b.CommandID) || b.CorrelationID != string(b.CommandID) || b.ActorKind != authorization.SubjectUser || actor == b.UserID || !validStoredGrantKey(b.TenantID, id) {
		return zero, identity.CommandResult{}, identity.UnavailableError{}
	}
	n := s.native
	version := receipt.Feature.AfterVersion
	a, err := n.readResultActivation(ctx, b.TenantID, id)
	if err != nil || a == nil || a.command != b.CommandID || a.policyID != b.PolicyID || a.policyVersion != b.PolicyVersion {
		return zero, receipt, storageReadError(ctx)
	}
	retained, err := n.readActivationHistory(ctx, b, a, version)
	if err != nil {
		return zero, receipt, err
	}
	g := retained.grant
	reviewers := make([]identity.UserID, 0, len(retained.approvals))
	for _, approval := range retained.approvals {
		reviewers = append(reviewers, approval.approver)
	}
	current := n.binding(startAction, b.CommandID, id, b.TenantID, actor, b.UserID)
	if err := authorizePrivateGrantResult(ctx, s.disclosure, current.PolicyVersion, n.config.Session.Validation.Clock.Now().UTC(), startAction, b, g.requester, reviewers); err != nil {
		return zero, receipt, err
	}
	// Current Start authorization is bound to the original approved scope,
	// which shares private custody with the request reason.
	original, err := openRequest(ctx, n.config.Envelopes, g.tenant, g.id, g.requester, g.target, g.digest, g.payload)
	if err != nil {
		return zero, receipt, storageReadError(ctx)
	}
	if err := n.authorize(ctx, current, original.request.Scope()); err != nil {
		return zero, receipt, err
	}
	history, err := n.openActivationHistory(ctx, retained, original.request)
	if err != nil {
		return zero, receipt, err
	}
	result, err := impersonation.RestoreStartedGrant(history)
	if err != nil || result.Grant.Version() != version || !result.Grant.ExpiresAt().Equal(g.expiresAt) {
		return zero, receipt, storageReadError(ctx)
	}
	if err := n.requireActor(ctx, auth, b); err != nil {
		return zero, identity.CommandResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return zero, receipt, err
	}
	return result, receipt, nil
}

type retainedActivationHistory struct {
	grant     grantRecord
	active    retainedResultActivation
	approvals []approvalRecord
}

func (s *Service) readActivationHistory(ctx context.Context, b identity.CommandBinding, active *retainedResultActivation, startVersion uint64) (retainedActivationHistory, error) {
	var zero retainedActivationHistory
	a := active.bindings
	if a.ActorID != identity.UserID(b.ActorID) || a.TargetID != b.UserID ||
		active.status == impersonation.StatusActive && active.version != startVersion ||
		active.status != impersonation.StatusActive && active.version != startVersion+1 {
		return zero, storageReadError(ctx)
	}
	g, err := s.readTerminalOriginalGrant(ctx, b, string(a.ActorID), active.digest[:], a.StartedAt)
	if err != nil {
		return zero, err
	}
	result := retainedActivationHistory{grant: g, active: *active}
	result.active.bindings.GrantVersion = startVersion
	if startVersion == 1 {
		if active.approval != "" {
			return zero, storageReadError(ctx)
		}
		return result, nil
	}
	if startVersion < 3 || startVersion > 34 || active.approval == "" {
		return zero, storageReadError(ctx)
	}
	count := int(startVersion) - 2
	if count == 1 {
		approval, err := observeRetainedApproval(ctx, s.pool, g)
		if err != nil {
			return zero, storageReadError(ctx)
		}
		result.approvals = []approvalRecord{approval}
	} else {
		result.approvals, err = s.readTerminalApprovalOrdinals(ctx, g, count)
		if err != nil {
			return zero, err
		}
	}
	last := result.approvals[count-1]
	if active.approval != last.commandID || active.approver != last.approver {
		return zero, storageReadError(ctx)
	}
	for _, approval := range result.approvals {
		if approval.commandID == active.command || approval.commandID == b.CommandID {
			return zero, storageReadError(ctx)
		}
	}
	return result, nil
}

func (s *Service) openActivationHistory(ctx context.Context, retained retainedActivationHistory, request impersonation.Request) (impersonation.ActivationHistory, error) {
	a := retained.active
	policy := request.Policy()
	if a.policyID != policy.ID() || a.policyVersion != policy.Version() {
		return impersonation.ActivationHistory{}, storageReadError(ctx)
	}
	approvals, err := s.openTerminalApprovalInputs(ctx, retained.grant, request, retained.approvals)
	if err != nil {
		return impersonation.ActivationHistory{}, err
	}
	a.bindings.Policy = policy
	return impersonation.ActivationHistory{Request: request, RequestedAt: retained.grant.requestedAt, Approvals: approvals, Activation: a.bindings}, nil
}
