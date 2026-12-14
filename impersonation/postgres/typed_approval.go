package impersonationpostgres

import (
	"bytes"
	"context"
	"errors"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

const legacyApprovalResultSQL = `SELECT command_id,approver_id,decided_at,1::smallint,requester_id,request_digest
 FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2 AND target_id=$3 AND command_id=$4 AND approver_id=$5`

const approvalResultPrefixSQL = `SELECT command_id,approver_id,decided_at,request_version,requester_id,request_digest
 FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2 AND target_id=$3 AND request_version<=$4
 ORDER BY request_version LIMIT 33`

// ApproveQuorum returns the quorum immediately after the original committed
// approval, under current disclosure authority. Later decisions do not change
// that result. As with Approve, inspect the receipt for noncommitted outcomes.
func (s *KeyedApprovalService) ApproveQuorum(ctx context.Context, input KeyedApprovalInput) (impersonation.ApproveResult, identity.CommandResult, error) {
	if s == nil || s.native == nil || ctx == nil {
		return impersonation.ApproveResult{}, identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.native.config.Coordinator.MaximumDuration)
	defer stop()
	receipt, err := s.Approve(bounded, input)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return impersonation.ApproveResult{}, receipt, err
	}
	return s.native.projectApprovalQuorum(bounded, input.Authentication, receipt)
}

// RecoverApproveQuorum returns an approval's original post-command quorum
// only to the original authenticated reviewer with current recovery and
// named-grant approval permission. It never recovers another operation or
// reinterprets the historical threshold using today's selected policy.
func (s *Service) RecoverApproveQuorum(ctx context.Context, auth Authentication, binding identity.CommandBinding) (impersonation.ApproveResult, identity.CommandResult, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return impersonation.ApproveResult{}, identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	if binding.OperationID != approveAction {
		return impersonation.ApproveResult{}, identity.CommandResult{}, identity.ForbiddenError{}
	}
	bounded, stop := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer stop()
	receipt, err := s.Recover(bounded, auth, binding)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return impersonation.ApproveResult{}, receipt, err
	}
	return s.projectApprovalQuorum(bounded, auth, receipt)
}

func (s *Service) projectApprovalQuorum(ctx context.Context, auth Authentication, receipt identity.CommandResult) (impersonation.ApproveResult, identity.CommandResult, error) {
	var zero impersonation.ApproveResult
	op, _ := approvalOperation(approveAction)
	binding := receipt.Binding
	id := impersonation.GrantID(binding.RecordID)
	reviewer := identity.UserID(binding.ActorID)
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Validate() != nil || receipt.Feature == nil || receipt.Feature.Operation != op ||
		receipt.Feature.BeforeVersion < 1 || receipt.Feature.BeforeVersion > 32 || receipt.Feature.AfterVersion != receipt.Feature.BeforeVersion+1 ||
		binding.CorrelationID != string(binding.CommandID) || binding.RecordID == string(binding.CommandID) ||
		binding.ActorKind != authorization.SubjectUser || reviewer == binding.UserID || !validStoredGrantKey(binding.TenantID, id) {
		return zero, identity.CommandResult{}, identity.UnavailableError{}
	}
	ordinal := int16(receipt.Feature.BeforeVersion)
	// Anchor through columns shared by old and migrated stores. The frozen
	// original policy decides whether the historical prefix needs v10, not
	// the currently selected writer profile.
	key := []any{string(binding.TenantID), binding.RecordID, string(binding.UserID)}
	anchor, err := s.readApprovalMetadata(ctx, binding, 1, legacyApprovalResultSQL, append(key, string(binding.CommandID), string(binding.ActorID))...)
	if err != nil {
		return zero, receipt, err
	}
	grant, err := s.readOriginalRequestGrant(ctx, binding, id, anchor.requester)
	if err != nil {
		if errors.Is(err, errReasonErased) {
			return s.projectErasedApprovalQuorum(ctx, auth, receipt, anchor, ordinal)
		}
		return zero, receipt, err
	}
	required := grant.Request().Policy().RequiredApprovals()
	if grant.Request().Digest() != anchor.digest || int(ordinal) > required {
		return zero, receipt, storageReadError(ctx)
	}
	decisions := anchor.approvals
	if required > 1 {
		prefix, err := s.readApprovalMetadata(ctx, binding, ordinal, approvalResultPrefixSQL, append(key, ordinal)...)
		if err != nil {
			return zero, receipt, err
		}
		if prefix.requester != anchor.requester || prefix.digest != anchor.digest || prefix.approvals[ordinal-1] != decisions[0] {
			return zero, receipt, storageReadError(ctx)
		}
		decisions = prefix.approvals
	}
	quorum, err := impersonation.NewApprovalQuorum(grant, decisions)
	if err != nil || quorum.Version != receipt.Feature.AfterVersion {
		return zero, receipt, storageReadError(ctx)
	}
	current := s.binding(approveAction, binding.CommandID, id, binding.TenantID, reviewer, binding.UserID)
	if err := s.authorize(ctx, current, grant.Request().Scope()); err != nil {
		return zero, identity.CommandResult{}, err
	}
	if err := s.requireActor(ctx, auth, binding); err != nil {
		return zero, identity.CommandResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return zero, receipt, err
	}
	return impersonation.ApproveResult{Quorum: quorum}, receipt, nil
}

type historicalApprovalPrefix struct {
	requester identity.UserID
	digest    [32]byte
	approvals []impersonation.QuorumApproval
}

func (s *Service) readApprovalMetadata(ctx context.Context, binding identity.CommandBinding, ordinal int16, query string, args ...any) (historicalApprovalPrefix, error) {
	rows, err := s.pool.Raw().Query(ctx, query, args...)
	if err != nil {
		return historicalApprovalPrefix{}, storageReadError(ctx)
	}
	defer rows.Close()
	prefix := historicalApprovalPrefix{approvals: make([]impersonation.QuorumApproval, 0, ordinal)}
	commands := make(map[identity.CommandID]struct{}, ordinal)
	for rows.Next() {
		var command, approver, requester string
		var digest []byte
		var step int16
		var decision impersonation.QuorumApproval
		if err := rows.Scan(&command, &approver, &decision.DecidedAt, &step, &requester, &digest); err != nil {
			return historicalApprovalPrefix{}, storageReadError(ctx)
		}
		commandID, err := identity.ParseCommandID(command)
		_, duplicate := commands[commandID]
		decision.ApproverID = identity.UserID(approver)
		decision.DecidedAt = decision.DecidedAt.UTC()
		if err != nil || duplicate || command == binding.RecordID || !validStorageID(requester) ||
			!storageExactTime(decision.DecidedAt) || len(digest) != len(prefix.digest) || step != int16(len(prefix.approvals))+1 || step > ordinal ||
			step == ordinal && (binding.CommandID != commandID || string(binding.ActorID) != approver) {
			return historicalApprovalPrefix{}, storageReadError(ctx)
		}
		if step == 1 {
			prefix.requester = identity.UserID(requester)
			prefix.digest = [32]byte(digest)
		} else if prefix.requester != identity.UserID(requester) || !bytes.Equal(prefix.digest[:], digest) {
			return historicalApprovalPrefix{}, storageReadError(ctx)
		}
		commands[commandID] = struct{}{}
		prefix.approvals = append(prefix.approvals, decision)
	}
	if rows.Err() != nil || len(prefix.approvals) != int(ordinal) {
		return historicalApprovalPrefix{}, storageReadError(ctx)
	}
	return prefix, nil
}
