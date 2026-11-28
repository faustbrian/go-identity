package impersonation

import (
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// ApproveResult reports the original post-command quorum, not current state
// or authority to impersonate. Its zero value is invalid.
type ApproveResult struct {
	Quorum QuorumResult
}

// QuorumResult reports decision metadata in original commit order. The caller
// owns its Approvals slice. It contains no reasons, proofs or credentials.
type QuorumResult struct {
	GrantID           GrantID          `json:"grantID"`
	RequiredApprovals int              `json:"requiredApprovals"`
	Approvals         []QuorumApproval `json:"approvals"`
	Status            Status           `json:"status"`
	Version           uint64           `json:"version"`
}

// QuorumApproval is the safe metadata of one decision in a quorum result.
type QuorumApproval struct {
	ApproverID identity.UserID `json:"approverID"`
	DecidedAt  time.Time       `json:"decidedAt"`
}

// NewApprovalQuorum projects the nonempty ordered decision prefix immediately
// after a committed Approve command. The adapter must establish that prefix's
// authority and scope independently. Supply the original version-one pending
// grant, not a current grant. This function cannot authenticate any decision.
func NewApprovalQuorum(original Grant, decisions []QuorumApproval) (QuorumResult, error) {
	request := original.Request()
	required := request.Policy().RequiredApprovals()
	if original.Status() != StatusPendingApproval || original.Version() != 1 || len(decisions) == 0 || len(decisions) > required {
		return QuorumResult{}, ErrInvalidInput
	}
	seen := make(map[identity.UserID]struct{}, len(decisions))
	for _, decision := range decisions {
		user := decision.ApproverID
		_, duplicate := seen[user]
		if _, err := NewActor(request.Tenant(), user); err != nil || duplicate || user == request.Actor().User() || user == request.Target().User() ||
			decision.DecidedAt.Before(original.RequestedAt()) || !decision.DecidedAt.Before(original.ExpiresAt()) {
			return QuorumResult{}, ErrInvalidInput
		}
		seen[user] = struct{}{}
	}
	status := StatusPendingApproval
	if len(decisions) == required {
		status = StatusApproved
	}
	owned := slices.Clone(decisions)
	for i := range owned {
		owned[i].DecidedAt = owned[i].DecidedAt.Round(0).UTC()
	}
	return QuorumResult{GrantID: original.ID(), RequiredApprovals: required, Approvals: owned, Status: status, Version: uint64(len(owned) + 1)}, nil
}
